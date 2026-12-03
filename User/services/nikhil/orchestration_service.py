"""
Secondary Deep Analysis orchestrator — deterministic evidence collection pipeline.
Orchestrates all collectors, the AI gatekeeper and the AI provider chain.
The orchestrator is NORMAL DETERMINISTIC CODE — no LLM decides the workflow.

Time limits
-----------
* Overall budget: ``settings.NIKHIL_MAX_SECONDS`` (env ``NIKHIL_MAX_SECONDS``,
  default 45 s). It must stay below the gunicorn worker timeout (render.yaml).
* Per-collector limits (``COLLECTOR_LIMITS``), each also capped by the remaining
  overall budget. A collector that exceeds its limit is recorded as TIMEOUT and
  the investigation continues with the evidence that is available.
* Collectors also enforce their own internal network timeouts, so abandoned
  worker threads finish on their own; they are never left unbounded.

Concurrency
-----------
Webpage, network and visual collectors are independent and run concurrently.
Threat intelligence needs the resolved IP, so it starts as soon as the network
collector finishes (overlapping with webpage/visual). Prompt-injection detection
needs the webpage evidence. AI needs everything, so it runs last.
Each task runs inside a copy of the request's ``contextvars`` context so tenant
database routing (``User.db_manager.get_current_db``) is preserved in workers;
worker DB connections are closed when the task ends. Tenant identity is also
passed explicitly to every collector that persists or reads tenant data.

Resource bounds
---------------
The worker pool is process-wide and bounded (``SECONDARY_ANALYSIS_WORKERS``,
default 8); Chromium runs are limited by a semaphore (``VISUAL_MAX_CONCURRENT``,
default 1) because the browser dominates memory on the free tier.

Outbound privacy
----------------
When the outbound security policy rejects the target (private, loopback,
internal, cloud-metadata...), the URL and page evidence are NOT sent to external
threat-intelligence or LLM providers; the investigation is marked incomplete and
cannot conclude Benign.
"""
import concurrent.futures
import contextvars
import inspect
import logging
import os
import threading
import time

from django.conf import settings

from User.security.redaction import safe_exception_message
from User.security.tenancy import tenant_id_for_alias, is_valid_tenant_id
from User.services.nikhil.webpage_analyzer import WebpageAnalyzer
from User.services.nikhil.network_analyzer import NetworkAnalyzer
from User.services.nikhil.visual_analyzer import VisualAnalyzer
from User.services.nikhil.threat_intel import ThreatIntelService
from User.services.nikhil.prompt_injection import PromptInjectionDetector
from User.services.nikhil.ai_analyzer import AIAnalyzer
from User.services.nikhil.trusted_domains import TrustedDomainService
from User.services.nikhil.mongodb_repository import MongoDBRepository

logger = logging.getLogger(__name__)

_pool_lock = threading.Lock()
_pool = None


def _collector_pool():
    """Process-wide bounded worker pool (not per request: a per-request
    ``with ThreadPoolExecutor`` blocks on exit until every task finishes,
    which defeats any time limit)."""
    global _pool
    with _pool_lock:
        if _pool is None:
            workers = int(os.environ.get('SECONDARY_ANALYSIS_WORKERS', '8'))
            _pool = concurrent.futures.ThreadPoolExecutor(
                max_workers=max(2, workers), thread_name_prefix='secondary-analysis')
        return _pool


_visual_slots = threading.BoundedSemaphore(max(1, int(os.environ.get('VISUAL_MAX_CONCURRENT', '1'))))
VISUAL_QUEUE_SECONDS = 8.0


def _close_thread_db_connections():
    try:
        from django.db import connections
        connections.close_all()
    except Exception:
        pass


def _run_timed(name, fn):
    """Run a collector, capturing duration/outcome. Executed in a worker thread."""
    started = time.perf_counter()
    try:
        result = fn()
        return {'name': name, 'result': result, 'error': None,
                'seconds': round(time.perf_counter() - started, 3)}
    except Exception as exc:
        logger.error("%s collector raised %s", name, type(exc).__name__)
        return {'name': name, 'result': None, 'error': safe_exception_message(exc, limit=200),
                'seconds': round(time.perf_counter() - started, 3)}
    finally:
        _close_thread_db_connections()


class FallbackOrchestrator:
    """
    Orchestrates all Secondary Deep Analysis evidence-gathering modules.
    Fault-tolerant: failure or timeout of any single module does NOT crash the
    scan pipeline and does not discard evidence gathered by other modules.
    """

    MAX_TOTAL_SECONDS = 45  # default overall budget (settings.NIKHIL_MAX_SECONDS)
    COLLECTOR_LIMITS = {
        'webpage': 15.0,
        'network': 12.0,
        'visual': 20.0,
        'threat_intelligence': 20.0,
        'ai_analysis': 30.0,
    }
    MIN_SECONDS_FOR_AI = 5.0

    # Statuses meaning "the collector could not do its job" (infrastructure),
    # as opposed to evidence about the target (e.g. connection refused by the site).
    # BLOCKED (outbound policy) is included: the target was never inspected.
    INCOMPLETE_STATUSES = {
        'webpage': {'TIMEOUT', 'ERROR', 'BLOCKED', 'FAILED', 'UNAVAILABLE', 'SKIPPED',
                    'SSL_ERROR', 'REDIRECT_ERROR', 'ACCESS_DENIED', 'HTTP_ERROR'},
        'network': {'TIMEOUT', 'ERROR', 'FAILED', 'BLOCKED'},
        'threat_intelligence': {'TIMEOUT', 'ERROR', 'UNAVAILABLE', 'RATE_LIMITED', 'SKIPPED_PRIVATE_TARGET'},
    }
    PROVIDER_FAILURE_STATUSES = {'UNAVAILABLE', 'AUTH_ERROR', 'RATE_LIMITED', 'TIMEOUT', 'ERROR',
                                 'CONFIGURATION_BLOCKED'}
    AI_FAILURE_STATUSES = {'TIMEOUT', 'ERROR', 'UNAVAILABLE', 'RATE_LIMITED', 'QUOTA_EXCEEDED',
                           'BLOCKED', 'INVALID_RESPONSE'}

    def __init__(self):
        self.webpage_analyzer = WebpageAnalyzer()
        self.network_analyzer = NetworkAnalyzer()
        self.visual_analyzer = VisualAnalyzer()
        self.threat_intel_service = ThreatIntelService()
        self.prompt_injection_detector = PromptInjectionDetector()
        self.ai_analyzer = AIAnalyzer()
        self.trusted_domain_service = TrustedDomainService()
        self._mongo_repo = None

    @property
    def mongo_repo(self):
        # Lazy: only touched when evidence is stored; the shared client makes this cheap.
        if self._mongo_repo is None:
            self._mongo_repo = MongoDBRepository()
        return self._mongo_repo

    @mongo_repo.setter
    def mongo_repo(self, value):
        self._mongo_repo = value

    @classmethod
    def budget_seconds(cls):
        try:
            return float(getattr(settings, 'NIKHIL_MAX_SECONDS', cls.MAX_TOTAL_SECONDS) or cls.MAX_TOTAL_SECONDS)
        except (TypeError, ValueError):
            return float(cls.MAX_TOTAL_SECONDS)

    @staticmethod
    def external_lookups_allowed(url, network_evidence):
        """May this target's URL/evidence be sent to external TI or LLM providers?

        Fail closed. Allowed when the network collector validated the destination as
        public (status SUCCESS: every resolved address passed the outbound policy),
        or -- when network evidence is unavailable (timeout/error) -- only for a
        non-IP hostname under a recognised public suffix. Never for a BLOCKED
        target, IP literals that were not validated, or names without a public
        suffix (localhost, intranet.corp, *.internal...).
        """
        status = (network_evidence or {}).get("status")
        if status == "BLOCKED":
            return False
        if status == "SUCCESS":
            return True
        try:
            from User.services.domain_normalization import normalize_url
            norm = normalize_url(url)
        except Exception:
            return False
        return bool(norm.hostname) and not norm.is_ip and bool(norm.suffix)

    # Safety margin between the visual run's own deadline and the collector limit, so
    # the browser is closed by the collector itself instead of being abandoned while
    # still holding the (single) browser slot.
    VISUAL_DEADLINE_MARGIN = 2.0

    def _run_visual(self, url, scan_id, tenant_id, investigation_id, limit_seconds=None):
        """Chromium is the heaviest collector: cap concurrent browsers per process."""
        submitted = time.perf_counter()
        if not _visual_slots.acquire(timeout=VISUAL_QUEUE_SECONDS):
            return {"status": "UNAVAILABLE", "error": "Visual analysis skipped: browser capacity busy",
                    "visual_findings": [], "screenshot_reference": None}
        try:
            limit = limit_seconds if limit_seconds is not None else self.COLLECTOR_LIMITS['visual']
            waited = time.perf_counter() - submitted
            deadline = limit - waited - self.VISUAL_DEADLINE_MARGIN
            kwargs = {'scan_id': scan_id, 'tenant_id': tenant_id, 'investigation_id': investigation_id}
            try:
                if 'deadline_seconds' in inspect.signature(self.visual_analyzer.analyze_visual).parameters:
                    kwargs['deadline_seconds'] = deadline
            except (TypeError, ValueError):
                pass  # test doubles without an inspectable signature
            return self.visual_analyzer.analyze_visual(url, **kwargs)
        finally:
            _visual_slots.release()

    @staticmethod
    def _submit(name, fn):
        """Returns (future, submitted_at). Per-collector limits count from submission."""
        ctx = contextvars.copy_context()  # one copy per task: tenant DB routing in workers
        return _collector_pool().submit(ctx.run, _run_timed, name, fn), time.perf_counter()

    @classmethod
    def assess_completeness(cls, evidence_data):
        """Return (is_complete, [reasons]) for an evidence bundle."""
        reasons = []
        for name, bad in cls.INCOMPLETE_STATUSES.items():
            collector = evidence_data.get(name) or {}
            status = collector.get('status')
            if status in bad:
                # Say exactly what is missing and why (category + collector message).
                why = collector.get('failure_category') or ''
                message = str(collector.get('error') or '').strip()
                detail = "; ".join(x for x in (why, message[:160]) if x)
                reasons.append(f"{name.replace('_', ' ')}: {status}" + (f" ({detail})" if detail else ""))
        ti = evidence_data.get('threat_intelligence') or {}
        if ti.get('status') == 'PARTIAL':
            # URL/domain reputation (ThreatFox, URLhaus) is what a Benign verdict leans
            # on; if either did not answer, absence of a match is not verified.
            sources = ti.get('sources') or {}
            failed = [f"{name} {(sources.get(key) or {}).get('status')}"
                      for key, name in (('threatfox', 'ThreatFox'), ('urlhaus', 'URLhaus'))
                      if (sources.get(key) or {}).get('status') in cls.PROVIDER_FAILURE_STATUSES]
            if failed:
                reasons.append("threat intelligence: PARTIAL (" + ", ".join(failed) + ")")
        if ((evidence_data.get('network') or {}).get('ip_resolution') or {}).get('timed_out'):
            reasons.append("network: DNS resolution timed out")
        if (evidence_data.get('investigation_policy') or {}).get('external_lookups') is False:
            reasons.append("outbound policy: target is not a public destination; "
                           "external threat intelligence and AI were not consulted")
        ai = evidence_data.get('ai_analysis') or {}
        if (ai.get('ai_required') and ai.get('status') in cls.AI_FAILURE_STATUSES | {'NOT_RUN'}
                and not (ai.get('gatekeeper') or {}).get('deterministic_sufficient')):
            reasons.append(f"ai analysis: {ai.get('status')}")
        if ai.get('skipped_for_budget'):
            reasons.append("ai analysis: skipped (time budget)")
        return (not reasons), reasons

    def perform_deep_analysis(self, scan_id, url, initial_prediction=None, initial_confidence=None,
                              pari_features=None, tenant_id=None, db_alias=None, investigation_id=None):
        """
        Execute deep analysis modules safely and assemble structured evidence.

        Args:
            tenant_id: server-derived tenant ('user:<id>' | 'guest'); derived from
                       db_alias / request context when omitted.
            db_alias: tenant database alias for SQL history.
            investigation_id: Scan.investigation_id (globally unique).

        Returns:
            tuple: (dict evidence_data, str mongo_doc_id)
        """
        from User.db_manager import get_current_db
        db_alias = db_alias or get_current_db() or 'guest_db'
        if not is_valid_tenant_id(tenant_id):
            tenant_id = tenant_id_for_alias(db_alias)
        budget = self.budget_seconds()
        start_time = time.time()
        t0 = time.perf_counter()

        def remaining():
            return max(0.0, budget - (time.perf_counter() - t0))

        timings = {}

        def collect(name, submitted, fallback):
            future, submitted_at = submitted
            limit = self.COLLECTOR_LIMITS.get(name, budget)
            # The limit runs from the collector's submission, not from when we start
            # waiting on it (collectors are awaited one after another).
            wait = max(0.0, min(submitted_at + limit - time.perf_counter(), remaining()))
            try:
                outcome = future.result(timeout=wait)
            except concurrent.futures.TimeoutError:
                future.cancel()  # no-op if already running; drops it if still queued
                ran_for = round(time.perf_counter() - submitted_at, 3)
                timings[name] = {'seconds': ran_for, 'status': 'TIMEOUT', 'limit': round(limit, 1)}
                logger.warning("Scan %s: %s collector stopped after %.1fs (limit %.1fs, budget left %.1fs)",
                               scan_id, name, ran_for, limit, remaining())
                return fallback('TIMEOUT', f"Collector exceeded its time limit ({ran_for:.0f}s)")
            result = outcome['result']
            if outcome['error'] is not None or not isinstance(result, dict):
                timings[name] = {'seconds': outcome['seconds'], 'status': 'ERROR'}
                return fallback('ERROR', outcome['error'] or 'Collector returned no evidence')
            timings[name] = {'seconds': outcome['seconds'], 'status': result.get('status', 'UNKNOWN')}
            return result

        logger.info("Secondary Deep Analysis started for scan %s (budget %.0fs)", scan_id, budget)

        if pari_features is None and url:
            try:
                from User.services.ml_service import MLPredictionService
                pari_features = MLPredictionService.extract_pari_features(url)
            except Exception as e:
                logger.warning("Could not extract Primary Analysis features for scan %s: %s",
                               scan_id, type(e).__name__)
                pari_features = None

        # 1-3. Independent collectors, concurrently.
        fut_webpage = self._submit('webpage', lambda: self.webpage_analyzer.analyze_webpage(url))
        fut_network = self._submit('network', lambda: self.network_analyzer.analyze_network(url))
        visual_limit = min(self.COLLECTOR_LIMITS['visual'], remaining())
        fut_visual = self._submit('visual', lambda: self._run_visual(
            url, scan_id, tenant_id, investigation_id, limit_seconds=visual_limit))

        network_evidence = collect('network', fut_network, lambda st, err: {
            "status": st, "error": err, "network_findings": [], "ip_resolution": {}, "domain": None})

        # Fail closed: the URL goes to external threat-intelligence / LLM providers only
        # if the target is known to be public (see external_lookups_allowed).
        external_ok = self.external_lookups_allowed(url, network_evidence)

        # 4. Threat intelligence: starts as soon as network evidence (IP) is available.
        resolved_ip = (network_evidence.get("ip_resolution") or {}).get("primary_ip")
        domain_name = network_evidence.get("domain")
        fut_ti = self._submit('threat_intelligence', lambda: self.threat_intel_service.analyze_threat_intel(
            url, domain=domain_name, ip=resolved_ip, scan_id=scan_id, db_alias=db_alias,
            external_lookups=external_ok))

        webpage_evidence = collect('webpage', fut_webpage, lambda st, err: {
            "status": st, "error": err, "indicators": [], "findings": []})
        threat_intel_evidence = collect('threat_intelligence', fut_ti, lambda st, err: {
            "status": st, "error": err, "external_indicators": [], "sources": {}, "summary": {}})
        visual_evidence = collect('visual', fut_visual, lambda st, err: {
            "status": st, "error": err, "visual_findings": [], "screenshot_reference": None})

        # 4b. Trusted domain lookup (local, fast) merged into threat intel
        t = time.perf_counter()
        try:
            threat_intel_evidence["trusted_domain"] = self.trusted_domain_service.lookup_domain(url)
            threat_intel_evidence["url_features"] = self.trusted_domain_service.extract_url_features(url)
        except Exception as e:
            logger.warning("Trusted domain service error for scan %s: %s", scan_id, type(e).__name__)
            threat_intel_evidence["trusted_domain"] = {"is_known": False, "evidence_type": "ERROR"}
            threat_intel_evidence["url_features"] = {"error": type(e).__name__}
        timings['trusted_domain'] = {'seconds': round(time.perf_counter() - t, 3), 'status': 'DONE'}

        # 5. Rule-based prompt-injection detection (local)
        t = time.perf_counter()
        try:
            prompt_injection_evidence = self.prompt_injection_detector.detect_prompt_injection(webpage_evidence)
        except Exception as e:
            logger.error("Prompt injection detection error for scan %s: %s", scan_id, type(e).__name__)
            prompt_injection_evidence = {"status": "UNAVAILABLE", "prompt_injection_detected": False,
                                         "error": type(e).__name__,
                                         "matched_patterns": [], "confidence": 0.0}
        timings['prompt_injection'] = {
            'seconds': round(time.perf_counter() - t, 3),
            'status': prompt_injection_evidence.get('status', 'NOT_CHECKED')}

        # 6. AI analysis (gatekeeper + provider manager), only if budget remains.
        # A webpage fetch blocked by policy (e.g. a redirect into a private network)
        # also keeps page evidence away from external AI providers.
        if external_ok and webpage_evidence.get("status") == "BLOCKED":
            external_ok = False
        if not external_ok:
            ai_evidence = {"status": "NOT_RUN", "ai_required": False, "ai_called": False,
                           "skipped_reason": "private_target",
                           "reasoning_summary": "Skipped: target rejected by outbound security policy; "
                                                "evidence not sent to external AI providers",
                           "authoritative": False, "timestamp": time.time()}
            timings['ai_analysis'] = {'seconds': 0.0, 'status': 'SKIPPED_POLICY'}
        elif remaining() < self.MIN_SECONDS_FOR_AI:
            logger.warning("Scan %s: %.1fs of budget left — skipping AI analysis", scan_id, remaining())
            ai_evidence = {"status": "NOT_RUN", "ai_required": False, "ai_called": False,
                           "skipped_for_budget": True,
                           "reasoning_summary": "Skipped: Secondary Deep Analysis time budget exhausted",
                           "authoritative": False, "timestamp": time.time()}
            timings['ai_analysis'] = {'seconds': 0.0, 'status': 'SKIPPED_BUDGET'}
        else:
            evidence_for_ai = {
                "webpage": webpage_evidence,
                "network": network_evidence,
                "visual": visual_evidence,
                "threat_intelligence": threat_intel_evidence,
                "prompt_injection": prompt_injection_evidence,
            }
            fut_ai = self._submit('ai_analysis', lambda: self.ai_analyzer.analyze_with_ai(
                evidence_for_ai, initial_prediction=initial_prediction,
                initial_confidence=initial_confidence, pari_features=pari_features))
            ai_evidence = collect('ai_analysis', fut_ai, lambda st, err: {
                "status": st, "ai_required": True, "ai_called": True, "error": err,
                "authoritative": False, "timestamp": time.time()})

        logger.info(
            "Scan %s AI analysis status=%s provider=%s model=%s attempts=%s latency_ms=%s",
            scan_id, ai_evidence.get('status', 'NOT_RUN'), ai_evidence.get('provider'),
            ai_evidence.get('model'), ai_evidence.get('provider_attempts', 0),
            ai_evidence.get('total_latency_ms', 0))

        initial_ml_data = {"class": initial_prediction, "confidence": initial_confidence}
        if pari_features is not None:
            initial_ml_data["pari_features"] = pari_features

        evidence_data = {
            "scan_id": scan_id,
            "tenant_id": tenant_id,
            "investigation_id": str(investigation_id) if investigation_id else None,
            "url": url,
            "initial_ml": initial_ml_data,
            "analysis_status": "COMPLETED",
            "webpage": webpage_evidence,
            "network": network_evidence,
            "visual": visual_evidence,
            "threat_intelligence": threat_intel_evidence,
            "prompt_injection": prompt_injection_evidence,
            "ai_analysis": ai_evidence,
            "investigation_policy": {"external_lookups": external_ok},
        }
        complete, reasons = self.assess_completeness(evidence_data)
        evidence_data["investigation"] = {
            "complete": complete,
            "incomplete_reasons": reasons,
            "budget_seconds": budget,
        }

        collection_seconds = round(time.perf_counter() - t0, 2)
        t = time.perf_counter()
        mongo_doc_id = self.mongo_repo.store_evidence(
            evidence_data, tenant_id=tenant_id, investigation_id=investigation_id)
        timings['forensic_store'] = {'seconds': round(time.perf_counter() - t, 3),
                                     'status': self.mongo_repo.forensic_status()}

        evidence_data["collector_timings"] = timings
        evidence_data["timestamps"] = {
            "started_at": start_time,
            "completed_at": time.time(),
            "duration_seconds": round(time.perf_counter() - t0, 2),
            "collection_seconds": collection_seconds,
        }
        evidence_data["forensic_storage"] = {
            "status": self.mongo_repo.forensic_status(),
            "durable": bool(self.mongo_repo.last_store_durable),
            "reference": mongo_doc_id,
        }

        logger.info(
            "Secondary Deep Analysis timings scan=%s total=%.2fs %s complete=%s forensic=%s",
            scan_id, evidence_data["timestamps"]["duration_seconds"],
            " ".join(f"{k}={v['seconds']:.2f}s[{v['status']}]" for k, v in timings.items()),
            complete, evidence_data["forensic_storage"]["status"],
        )
        return evidence_data, mongo_doc_id
