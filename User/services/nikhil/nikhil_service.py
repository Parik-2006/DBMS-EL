import logging
from django.conf import settings

logger = logging.getLogger(__name__)

class NikhilService:
    """
    Coordinates Secondary Deep Analysis for Primary Analysis (RandomForest).
    Called when Primary Analysis is UNCERTAIN (confidence < 0.75).
    """
    
    def __init__(self):
        self.orchestrator = None
        self.classifier = None
        self.mongo_repo = None
        
    def _get_orchestrator(self):
        if self.orchestrator is None:
            from User.services.nikhil.orchestration_service import FallbackOrchestrator
            self.orchestrator = FallbackOrchestrator()
        return self.orchestrator
    
    def _get_classifier(self):
        if self.classifier is None:
            from User.services.nikhil.final_classifier import FinalClassifier
            self.classifier = FinalClassifier()
        return self.classifier

    def _get_mongo_repo(self):
        if self.mongo_repo is None:
            orchestrator = self.orchestrator
            if orchestrator is not None and getattr(orchestrator, '_mongo_repo', None) is not None:
                # Reuse the repository the orchestrator already used for this investigation.
                self.mongo_repo = orchestrator._mongo_repo
            else:
                from User.services.nikhil.mongodb_repository import MongoDBRepository
                self.mongo_repo = MongoDBRepository()
        return self.mongo_repo

    @staticmethod
    def _apply_incomplete_guard(final_result, evidence_data):
        """An incomplete investigation must not conclude Benign.

        Absence of malicious evidence is only meaningful when the collectors that
        would have found it actually ran. When collectors timed out or external
        services were unavailable, a Benign outcome becomes Unknown / Needs Review.
        Malicious outcomes are kept: they rest on positive evidence that was found.
        """
        investigation = evidence_data.get("investigation") or {}
        if investigation.get("complete", True) or final_result.get("final_classification") != "Benign":
            return final_result
        reasons = investigation.get("incomplete_reasons") or []
        guarded = dict(final_result)
        guarded.update({
            "final_classification": "Unknown",
            "risk_level": "MEDIUM",
            "risk_score": 0.50,
            "evidence_summary": (
                "Unknown / Needs Review: investigation incomplete (" + "; ".join(reasons) + "). "
                "Available evidence leaned Benign, but Benign cannot be confirmed while "
                "evidence collectors or external services were unavailable."
            ),
        })
        corroboration = dict(guarded.get("corroboration") or {})
        corroboration["incomplete_investigation"] = True
        corroboration["unconfirmed_candidate"] = "Benign"
        guarded["corroboration"] = corroboration
        return guarded
    
    OUTBOX_REPLAY_PER_SCAN = 3

    @classmethod
    def _replay_outbox(cls, db_alias, tenant_id, mongo_repo):
        """MongoDB is reachable again: opportunistically replay a few queued
        documents of this tenant (bounded; full replay: manage.py sync_forensic_outbox)."""
        if not db_alias:
            return
        try:
            from User.services.nikhil import forensic_outbox
            summary = forensic_outbox.sync_pending(db_alias, repo=mongo_repo, limit=cls.OUTBOX_REPLAY_PER_SCAN)
            if summary.get('stored') or summary.get('superseded'):
                logger.info("Forensic outbox replay on %s: %s", db_alias, summary)
        except Exception as exc:
            logger.warning("Forensic outbox replay skipped: %s", type(exc).__name__)

    def analyze_uncertain_url(self, scan_data):
        """
        Perform deep evidence analysis and multi-family corroboration on an uncertain URL.
        
        Args:
            scan_data: Dict containing:
                - scan_id: int
                - url: str
                - initial_prediction: str
                - initial_confidence: float
                - scan_status: str
                
        Returns:
            dict: Comprehensive result adhering to the PARI fallback return contract
        """
        scan_id = scan_data.get("scan_id")
        url = scan_data.get("url")
        initial_prediction = scan_data.get("initial_prediction")
        initial_confidence = scan_data.get("initial_confidence")
        pari_features = scan_data.get("pari_features")
        db_alias = scan_data.get("db_alias")
        investigation_id = scan_data.get("investigation_id")
        tenant_id = scan_data.get("tenant_id")
        if not tenant_id:
            from User.db_manager import get_current_db
            from User.security.tenancy import tenant_id_for_alias
            db_alias = db_alias or get_current_db() or 'guest_db'
            tenant_id = tenant_id_for_alias(db_alias)

        logger.info("Secondary Deep Analysis requested for scan %s", scan_id)

        # 1. Orchestrate multi-module evidence collection (incl. AI gatekeeper + providers)
        orchestrator = self._get_orchestrator()
        evidence_data, mongo_doc_id = orchestrator.perform_deep_analysis(
            scan_id, url,
            initial_prediction=initial_prediction,
            initial_confidence=initial_confidence,
            pari_features=pari_features,
            tenant_id=tenant_id,
            db_alias=db_alias,
            investigation_id=investigation_id,
        )

        # 2. Perform multi-family evidence corroboration & rule-based classification
        classifier = self._get_classifier()
        final_result = classifier.classify(initial_prediction, initial_confidence, evidence_data)
        final_result = self._apply_incomplete_guard(final_result, evidence_data)
        investigation = evidence_data.get("investigation") or {"complete": True, "incomplete_reasons": []}

        # 3. Update MongoDB case record with final corroboration and classification
        forensic_status = (evidence_data.get("forensic_storage") or {}).get("status", "CACHE_ONLY")
        try:
            evidence_data["corroboration"] = final_result.get("corroboration", {})
            evidence_data["final_analysis"] = {
                "classification": final_result["final_classification"],
                "risk_level": final_result["risk_level"],
                "risk_score": final_result["risk_score"],
                "evidence_summary": final_result.get("evidence_summary", ""),
                "limitations": []
            }
            from User.db_manager import get_current_db
            outbox_alias = db_alias or get_current_db()
            mongo_repo = self._get_mongo_repo()
            ref = mongo_repo.store_evidence(evidence_data, tenant_id=tenant_id, investigation_id=investigation_id)
            forensic_status = mongo_repo.forensic_status()
            if mongo_repo.last_store_durable:
                mongo_doc_id = ref
                self._replay_outbox(outbox_alias, tenant_id, mongo_repo)
            elif mongo_repo.is_configured() and outbox_alias and scan_id is not None:
                # MongoDB is configured but did not accept the document: queue it
                # durably in the tenant database instead of a volatile cache only.
                from User.services.nikhil import forensic_outbox
                if forensic_outbox.enqueue(outbox_alias, scan_id, tenant_id, investigation_id,
                                           getattr(mongo_repo, 'last_document', None)):
                    forensic_status = "QUEUED"
            evidence_data["forensic_storage"] = {"status": forensic_status,
                                                 "durable": bool(mongo_repo.last_store_durable),
                                                 "queued": forensic_status == "QUEUED"}
        except Exception as e:
            forensic_status = "FAILED"
            logger.warning("Failed to update forensic evidence with final classification: %s", type(e).__name__)
        forensic_durable = forensic_status == "STORED"

        # 4. Extract module statuses for UI display
        ai_data = evidence_data.get("ai_analysis", {})
        ai_status = ai_data.get("status", "NOT_RUN")
        
        module_statuses = {
            "webpage": evidence_data.get("webpage", {}).get("status", "UNKNOWN"),
            "network": evidence_data.get("network", {}).get("status", "UNKNOWN"),
            "visual": evidence_data.get("visual", {}).get("status", "UNAVAILABLE"),
            "threat_intelligence": evidence_data.get("threat_intelligence", {}).get("status", "UNAVAILABLE"),
            "prompt_injection": evidence_data.get("prompt_injection", {}).get(
                "status", "NOT_CHECKED"),
            "ai": ai_status
        }

        # 5. Build AI display info
        ai_display = {
            "status": ai_status,
            "provider": ai_data.get("provider"),
            "model": ai_data.get("model"),
            "assessment": ai_data.get("assessment"),
            "ai_required": ai_data.get("ai_required", False),
            "ai_called": ai_data.get("ai_called", False),
            "provider_attempts": ai_data.get("provider_attempts", 0),
            "gatekeeper_reason": ai_data.get("gatekeeper", {}).get("reason", ""),
            "failover_reason": ai_data.get("failover_reason"),
            "reasoning_summary": ai_data.get("reasoning_summary", ""),
        }

        # 5b. Build Threat Intel display info
        ti_data = evidence_data.get("threat_intelligence", {})
        ti_summary = ti_data.get("summary", {})
        ti_sources = ti_data.get("sources", {})
        threat_intel_display = {
            "status": ti_data.get("status", "UNAVAILABLE"),
            "ui_summary": ti_summary.get("threat_intel_ui_summary", "Local SQL correlation active"),
            "positive_hits": ti_summary.get("positive_hits", 0),
            "sources_available": ti_summary.get("sources_available", 0),
            "threatfox": ti_sources.get("threatfox", {}).get("status", "NOT_RUN"),
            "threatfox_hits": ti_sources.get("threatfox", {}).get("hits", 0),
            "urlhaus": ti_sources.get("urlhaus", {}).get("status", "NOT_RUN"),
            "urlhaus_hits": ti_sources.get("urlhaus", {}).get("hits", 0),
            "abuseipdb": ti_sources.get("abuseipdb", {}).get("status", "NOT_RUN"),
            # A score is shown only when AbuseIPDB actually answered; an unavailable
            # lookup must never read as a verified 0% abuse result.
            "abuseipdb_score": (ti_sources.get("abuseipdb", {}).get("abuse_confidence_score")
                                if ti_sources.get("abuseipdb", {}).get("status") in ("SUCCESS", "NO_MATCH")
                                else None),
            "local_sql_scans": ti_sources.get("local_sql", {}).get("previous_scans_count", 0),
            "local_sql_malicious": ti_sources.get("local_sql", {}).get("known_malicious_in_domain", 0),
            "trusted_domain": ti_sources.get("trusted_domain", {}).get("category") if ti_sources.get("trusted_domain", {}).get("is_known") else "Not Listed",
        }

        # 6. Assemble PARI contract payload
        result = {
            "scan_id": scan_id,
            "analysis_status": "COMPLETED",
            "final_classification": final_result["final_classification"],
            "risk_level": final_result["risk_level"],
            "risk_score": final_result["risk_score"],
            "evidence_summary": final_result["evidence_summary"],
            "threat_indicators": final_result.get("threat_indicators", []),
            # Only a durable MongoDB id is a forensic reference; cache-only is reported separately.
            "mongo_document_reference": mongo_doc_id if forensic_durable else None,
            "forensic_status": forensic_status,
            "investigation_id": str(investigation_id) if investigation_id else None,
            "investigation_complete": bool(investigation.get("complete", True)),
            "incomplete_reasons": list(investigation.get("incomplete_reasons") or []),
            "collector_timings": evidence_data.get("collector_timings", {}),
            "original_prediction": initial_prediction,
            "original_confidence": initial_confidence,
            "evidence_breakdown": final_result.get("evidence_breakdown", {}),
            "corroboration": final_result.get("corroboration", {}),
            "module_statuses": module_statuses,
            "ai_display": ai_display,
            "threat_intel_display": threat_intel_display,
            "evidence_data": evidence_data,
        }
        
        logger.info("Secondary Deep Analysis complete for scan %s: %s (risk %s, complete=%s, forensic=%s)",
                    scan_id, result['final_classification'], result['risk_level'],
                    result['investigation_complete'], forensic_status)
        return result