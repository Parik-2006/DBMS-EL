import os
import re
import time
import logging

from django.conf import settings

from User.security import outbound
from User.security.redaction import safe_exception_message
from User.security.tenancy import is_valid_tenant_id, storage_key

logger = logging.getLogger(__name__)


class VisualAnalyzer:
    """
    Service for visual inspection and screenshot evidence collection.
    Produces EVIDENCE ONLY. Does not classify URLs independently.

    Phase 1 controlled-egress design
    --------------------------------
    The browser is never allowed to open network connections itself:

    * Chromium is launched with a black-hole proxy (``127.0.0.1:9``, with the
      implicit loopback bypass removed) and DNS prefetch / background networking
      disabled, so any request escaping interception fails.
    * Every request is intercepted (``context.route('**/*')``). Only GET/HEAD
      document/sub-resource requests are considered; each URL is validated by
      ``User.security.outbound`` and fetched by the DNS-pinned transport, then
      handed to the browser with ``route.fulfill``. DNS rebinding therefore
      cannot redirect the browser to an internal address.
    * JavaScript, downloads, service workers and permissions are disabled; TLS
      errors are NOT ignored (TLS is verified by the pinned transport).
    * Screenshots are stored under a tenant directory using the scan's
      globally unique investigation id and capped at SCREENSHOT_MAX_BYTES.

    Residual risk: Chromium runs with ``--no-sandbox`` on Render (no user
    namespaces). Set VISUAL_ANALYSIS_ENABLED=false to disable live browser
    analysis entirely. If Playwright is unavailable the result is UNAVAILABLE
    (never a fake success).
    """

    NAVIGATION_TIMEOUT_MS = 8000   # 8 seconds
    TOTAL_TIMEOUT_MS = 12000       # 12 seconds
    LAUNCH_TIMEOUT_MS = 10000      # Chromium start-up (Playwright default is 30 s)
    MAX_SUBRESOURCES = 40
    MAX_RESOURCE_BYTES = 2 * 1024 * 1024
    # Playwright's sync route handlers run one at a time on the dispatcher thread,
    # so sub-resources are fetched serially. Measured on github.com: 31 sub-requests
    # took 15.7 s in total and navigation never reached DOMContentLoaded within 8 s.
    # Sub-resources therefore share one time budget; once it is spent, the rest are
    # aborted and the page renders with what arrived.
    SUBRESOURCE_BUDGET_SECONDS = 5.0
    SUBRESOURCE_TIMEOUT_SECONDS = 3.0
    MAX_IMAGES = 15
    MIN_RUN_SECONDS = 6.0          # below this, a browser run cannot finish: report UNAVAILABLE
    SCREENSHOT_TIMEOUT_MS = 3000
    BLACKHOLE_PROXY = 'http://127.0.0.1:9'
    USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) PhishScan/1.0"
    BLOCKED_RESOURCE_TYPES = frozenset({'websocket', 'eventsource', 'manifest', 'ping', 'texttrack', 'media',
                                        'font', 'other'})
    BROWSER_ARGS = (
        "--no-sandbox",
        "--disable-setuid-sandbox",
        "--disable-dev-shm-usage",
        "--disable-gpu",
        "--disable-local-storage",
        "--dns-prefetch-disable",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-default-apps",
        "--disable-extensions",
        "--disable-sync",
        "--no-first-run",
        "--no-pings",
    )

    @staticmethod
    def screenshots_root():
        return os.path.join(getattr(settings, 'MEDIA_ROOT', os.path.join(settings.BASE_DIR, 'media')), 'screenshots')

    @classmethod
    def screenshot_location(cls, tenant_id, investigation_id):
        """(absolute_path, public_reference) for a tenant-scoped screenshot."""
        inv = str(investigation_id).replace('-', '').lower()
        if len(inv) != 32 or not all(c in '0123456789abcdef' for c in inv):
            raise ValueError('investigation_id must be a UUID')
        directory = os.path.join(cls.screenshots_root(), storage_key(tenant_id))
        return os.path.join(directory, f"{inv}.png"), f"/media/screenshots/{inv}.png"

    @classmethod
    def _base_evidence(cls, url):
        return {
            "status": "PENDING",
            "url": url,
            "screenshot_reference": None,
            "title": "",
            "visual_metadata": {},
            "visual_findings": [],
            "security_block": None,
            "error": None,
            "timestamp": time.time(),
        }

    @staticmethod
    def _is_main_document(request):
        """Top-level navigation request (the page itself), not a sub-resource or frame."""
        try:
            return bool(request.is_navigation_request()) and request.frame.parent_frame is None
        except Exception:
            return getattr(request, 'resource_type', '') == 'document'

    @classmethod
    def analyze_visual(cls, url, scan_id=None, tenant_id=None, investigation_id=None, deadline_seconds=None):
        """Render the page with controlled egress and capture a screenshot.

        ``deadline_seconds`` is the wall-clock time this run may use (the orchestrator
        passes what is left of the collector limit after waiting for a browser slot),
        so the browser is always shut down by this method rather than abandoned.
        """
        evidence = cls._base_evidence(url)
        run_started = time.monotonic()

        if not getattr(settings, 'VISUAL_ANALYSIS_ENABLED', True):
            evidence["status"] = "UNAVAILABLE"
            evidence["error"] = "Visual analysis disabled by configuration (VISUAL_ANALYSIS_ENABLED=false)"
            evidence["visual_findings"].append("Visual analysis disabled")
            return evidence

        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            evidence["status"] = "UNAVAILABLE"
            evidence["error"] = "Playwright browser automation not installed"
            evidence["visual_findings"].append("Visual analysis unavailable: Playwright not installed")
            return evidence

        if not is_valid_tenant_id(tenant_id) or not investigation_id:
            evidence["status"] = "UNAVAILABLE"
            evidence["error"] = "Visual analysis requires a server-side tenant and investigation identity"
            return evidence

        if deadline_seconds is not None and deadline_seconds < cls.MIN_RUN_SECONDS:
            evidence["status"] = "UNAVAILABLE"
            evidence["error"] = (f"Visual analysis skipped: only {deadline_seconds:.1f}s of the collector "
                                 "time limit remained after waiting for a browser slot")
            return evidence

        from User.services.nikhil.webpage_analyzer import WebpageAnalyzer
        candidates, scheme_inferred = WebpageAnalyzer.candidate_urls(url)
        evidence["scheme_inferred"] = scheme_inferred
        target_url = candidates[0]
        try:
            outbound.validate_url(target_url)
        except outbound.OutboundBlocked as blocked:
            evidence["status"] = "BLOCKED"
            evidence["security_block"] = blocked.reason
            evidence["error"] = f"Destination blocked by outbound security policy: {blocked.reason}"
            return evidence
        except outbound.OutboundError as err:
            evidence["status"] = "UNAVAILABLE"
            kind = err.detail.rsplit(': ', 1)[-1] if ': ' in (err.detail or '') else err.reason
            evidence["error"] = f"Destination could not be validated: {err.reason} ({kind})"
            return evidence

        path, reference = cls.screenshot_location(tenant_id, investigation_id)
        stats = {"fulfilled": 0, "blocked": 0, "failed": 0, "budget_aborted": 0, "images": 0,
                 "subresource_seconds": 0.0}
        main_doc = {"url": None, "failure": None, "status": None}
        nav = {"started": None, "closing": False}

        def handle_route(route, request):
            try:
                if nav["closing"]:
                    return route.abort('aborted')
                is_main = cls._is_main_document(request)
                if request.method not in ('GET', 'HEAD') or request.resource_type in cls.BLOCKED_RESOURCE_TYPES:
                    stats["blocked"] += 1
                    return route.abort('blockedbyclient')
                if not is_main:
                    if stats["fulfilled"] >= cls.MAX_SUBRESOURCES:
                        stats["blocked"] += 1
                        return route.abort('blockedbyclient')
                    if request.resource_type == 'image':
                        if stats["images"] >= cls.MAX_IMAGES:
                            stats["blocked"] += 1
                            return route.abort('blockedbyclient')
                        stats["images"] += 1
                    if (nav["started"] is not None and
                            time.monotonic() - nav["started"] > cls.SUBRESOURCE_BUDGET_SECONDS):
                        stats["budget_aborted"] += 1
                        return route.abort('timedout')
                started = time.monotonic()
                try:
                    resp = outbound.safe_request(
                        request.url, method=request.method,
                        headers={"User-Agent": WebpageAnalyzer.USER_AGENT,
                                 "Accept": request.headers.get('accept', '*/*'),
                                 "Accept-Encoding": "gzip, deflate"},
                        max_bytes=cls.MAX_RESOURCE_BYTES, max_redirects=3,
                        total_timeout=6.0 if is_main else cls.SUBRESOURCE_TIMEOUT_SECONDS)
                except outbound.OutboundBlocked as blocked:
                    stats["blocked"] += 1
                    if is_main:
                        main_doc.update(url=request.url, failure=f"blocked by outbound policy: {blocked.reason}")
                    return route.abort('blockedbyclient')
                except outbound.OutboundError as err:
                    stats["failed"] += 1
                    if is_main:
                        main_doc.update(url=request.url, failure=f"{err.reason}: {err.detail}".rstrip(': '))
                    return route.abort('failed')
                finally:
                    if not is_main:
                        stats["subresource_seconds"] += time.monotonic() - started
                stats["fulfilled"] += 1
                if is_main:
                    main_doc.update(url=request.url, status=resp.status)
                content_type = next((v for k, v in resp.headers.items() if k.lower() == 'content-type'),
                                    'application/octet-stream')
                return route.fulfill(status=resp.status, headers={'Content-Type': content_type}, body=resp.body)
            except Exception:
                stats["failed"] += 1
                try:
                    return route.abort('failed')
                except Exception:
                    return None

        budget_ms = None
        if deadline_seconds is not None:
            budget_ms = max(1000, int((deadline_seconds - (time.monotonic() - run_started)) * 1000))
        browser = None
        partial = False
        nav_error = None
        timings = {}
        try:
            with sync_playwright() as p:
                t = time.monotonic()
                launch_ms = cls.LAUNCH_TIMEOUT_MS if budget_ms is None else min(cls.LAUNCH_TIMEOUT_MS, budget_ms)
                browser = p.chromium.launch(headless=True, args=list(cls.BROWSER_ARGS),
                                            timeout=launch_ms,
                                            proxy={"server": cls.BLACKHOLE_PROXY, "bypass": "<-loopback>"})
                timings["launch_s"] = round(time.monotonic() - t, 2)
                context = browser.new_context(
                    viewport={"width": 1280, "height": 800},
                    java_script_enabled=False,
                    accept_downloads=False,
                    service_workers='block',
                    ignore_https_errors=False,
                    permissions=[],
                    user_agent=cls.USER_AGENT,
                )
                context.route('**/*', handle_route)
                page = context.new_page()

                def remaining_ms():
                    if deadline_seconds is None:
                        return cls.TOTAL_TIMEOUT_MS
                    return int((deadline_seconds - (time.monotonic() - run_started)) * 1000)

                navigated = False
                for index, candidate in enumerate(candidates):
                    nav_ms = min(cls.NAVIGATION_TIMEOUT_MS, max(1000, remaining_ms() - cls.SCREENSHOT_TIMEOUT_MS - 500))
                    page.set_default_navigation_timeout(nav_ms)
                    page.set_default_timeout(min(cls.TOTAL_TIMEOUT_MS, max(1000, remaining_ms())))
                    main_doc.update(url=None, failure=None, status=None)
                    nav["started"] = time.monotonic()
                    try:
                        page.goto(candidate, wait_until="domcontentloaded")
                        target_url = candidate
                        navigated = True
                        break
                    except Exception as exc:  # playwright Error / TimeoutError
                        nav_error = exc
                        failure = main_doc.get("failure") or ""
                        connect_level = ('connect_timeout' in failure or 'connection_refused' in failure
                                         or 'connect_error' in failure)
                        if main_doc.get("status") is not None and type(exc).__name__ == 'TimeoutError':
                            # Main document arrived; sub-resources were slow. Keep what rendered.
                            target_url = candidate
                            partial = True
                            break
                        if connect_level and index + 1 < len(candidates) and remaining_ms() > 4000:
                            continue  # scheme-less input: try HTTP after HTTPS failed to connect
                        target_url = candidate
                        break
                timings["navigation_s"] = round(time.monotonic() - nav["started"], 2)
                evidence["url_rendered"] = target_url
                if not navigated and not partial:
                    nav["closing"] = True
                    raise nav_error

                try:
                    evidence["title"] = (page.title() or '')[:300]
                except Exception:
                    pass
                nav["closing"] = True  # no more network: abort anything still queued
                os.makedirs(os.path.dirname(path), exist_ok=True)
                t = time.monotonic()
                page.set_default_timeout(min(cls.SCREENSHOT_TIMEOUT_MS, max(1000, remaining_ms())))
                page.screenshot(path=path, full_page=False)
                timings["screenshot_s"] = round(time.monotonic() - t, 2)
                browser.close()
                browser = None

            size = os.path.getsize(path) if os.path.exists(path) else 0
            max_bytes = getattr(settings, 'SCREENSHOT_MAX_BYTES', 5 * 1024 * 1024)
            if size == 0 or size > max_bytes:
                if os.path.exists(path):
                    os.remove(path)
                evidence["status"] = "UNAVAILABLE"
                evidence["error"] = "Screenshot rejected: empty or exceeds size limit"
                return evidence

            evidence["screenshot_reference"] = reference
            evidence["status"] = "PARTIAL" if partial else "SUCCESS"
            evidence["visual_metadata"] = {
                "viewport": {"width": 1280, "height": 800},
                "file_size_bytes": size,
                "main_document_status": main_doc.get("status"),
                "requests_fulfilled": stats["fulfilled"],
                "requests_blocked": stats["blocked"],
                "requests_failed": stats["failed"],
                "requests_aborted_time_budget": stats["budget_aborted"],
                "subresource_seconds": round(stats["subresource_seconds"], 2),
                "timings": timings,
                "egress": "controlled (pinned transport via route.fulfill; black-hole proxy)",
            }
            if partial:
                evidence["error"] = ("Navigation did not reach DOMContentLoaded within the time limit; "
                                     "screenshot shows the partially rendered page")
                evidence["visual_findings"].append("Partial screenshot captured (slow page resources)")
            else:
                evidence["visual_findings"].append("Screenshot captured with controlled egress")
            if (main_doc.get("status") or 0) >= 400:
                evidence["visual_findings"].append(
                    f"Screenshot shows the website's HTTP {main_doc['status']} response page, "
                    "not the requested content")
        except Exception as e:
            details = safe_exception_message(e, limit=600)
            details = re.sub(r'https?://[^\s\'"]+', '[target URL]', details)
            details = details.split('\n', 1)[0]
            if main_doc.get("failure"):
                # Replace Chromium's opaque net::ERR_FAILED with the real transport reason.
                details = f"main document fetch failed ({main_doc['failure']})"
            elif main_doc.get("status") is not None and main_doc["status"] >= 400:
                details = f"main document returned HTTP {main_doc['status']}; {details}"
            logger.warning("Visual analysis failed for scan %s: %s", scan_id, details)
            evidence["status"] = "UNAVAILABLE"
            evidence["error"] = f"Browser automation execution failed: {details}"
            evidence["visual_metadata"] = {"timings": timings, "requests_fulfilled": stats["fulfilled"],
                                           "requests_failed": stats["failed"]}
            evidence["visual_findings"].append("Visual capture error")
        finally:
            if browser is not None:
                try:
                    browser.close()
                except Exception:
                    pass
            evidence["duration_seconds"] = round(time.monotonic() - run_started, 2)
        return evidence

    @classmethod
    def analyze_fixture(cls, fixture_name, title="Fixture Page", findings=None):
        """Helper for test fixtures where controlled visual metadata is provided"""
        return {
            "status": "SUCCESS",
            "screenshot_reference": f"/media/screenshots/{fixture_name}.png",
            "title": title,
            "visual_metadata": {"viewport": {"width": 1280, "height": 800}, "fixture": True},
            "visual_findings": findings or ["Rendered visual layout verified from fixture"]
        }
