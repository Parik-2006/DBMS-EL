"""
AI Gatekeeper — Deterministic Decision Module
Decides whether AI analysis is warranted based on collected evidence.
Does NOT use any LLM. Pure rule-based logic.
"""
import logging

logger = logging.getLogger(__name__)


class AIGatekeeper:
    """
    Deterministic gatekeeper that evaluates whether AI analysis would
    meaningfully improve the investigation outcome.

    AI SHOULD NOT be called when:
    - Deterministic evidence is already strongly corroborated
    - No meaningful contradiction exists
    - Final classifier has enough evidence

    AI SHOULD be considered when:
    - Evidence families conflict
    - Webpage meaning is ambiguous
    - Visual/text evidence disagree
    - Threat intelligence conflicts with observed behavior
    - Prompt injection context is ambiguous
    - Final result would otherwise remain Unknown and meaningful evidence exists
    """

    @classmethod
    def evaluate(cls, evidence_data, initial_prediction=None, initial_confidence=None):
        """
        Evaluate whether AI analysis is necessary.

        Args:
            evidence_data: dict with collector results
            initial_prediction: str initial ML class
            initial_confidence: float initial ML confidence

        Returns:
            dict: {
                "ai_required": bool,
                "reason": str,
                "priority": "LOW"|"MEDIUM"|"HIGH",
                "triggers": list[str]
            }
        """
        triggers = []
        priority = "LOW"

        webpage = evidence_data.get("webpage", {})
        network = evidence_data.get("network", {})
        visual = evidence_data.get("visual", {})
        threat_intel = evidence_data.get("threat_intelligence", {})
        prompt_inj = evidence_data.get("prompt_injection", {})

        wp_status = webpage.get("status", "NOT_RUN")
        net_status = network.get("status", "NOT_RUN")
        wp_indicators = webpage.get("indicators", [])

        # Count available evidence families
        available_families = 0
        if wp_status == "SUCCESS":
            available_families += 1
        if net_status == "SUCCESS":
            available_families += 1
        if visual.get("status") in ("SUCCESS", "PARTIAL"):
            available_families += 1
        if threat_intel.get("status") in ("SUCCESS", "PARTIAL"):
            available_families += 1

        strong_malicious_indicators = [
            "PASSWORD_FORM", "CROSS_DOMAIN_FORM", "CREDENTIAL_HARVESTING_TEXT",
            "DEFACEMENT_TEXT", "SUSPICIOUS_DOWNLOAD"
        ]
        strong_count = sum(1 for ind in wp_indicators if ind in strong_malicious_indicators)

        # NOTE: there are deliberately no early "evidence sufficient" exits here.
        # Sufficiency is decided below from the *same* pipeline the final decision
        # uses (FinalClassifier -> completeness assessment -> incomplete-investigation
        # guard). Earlier shortcuts (">= 2 strong webpage indicators", "clean page +
        # valid TLS") declared evidence sufficient for cases the final decision then
        # reported as Unknown, so AI was skipped exactly when it could help (scans 124/125).
        ssl_info = network.get("ssl", {})
        is_clean_webpage = wp_status == "SUCCESS" and len(wp_indicators) == 0
        has_valid_ssl = ssl_info.get("verified") is True

        # ---- Check for conditions where AI would help ----

        # Conflict: clean webpage but suspicious network
        if is_clean_webpage and not has_valid_ssl and net_status == "SUCCESS":
            triggers.append("WEBPAGE_NETWORK_CONFLICT")
            priority = "MEDIUM"

        # Conflict: initial ML says malicious but webpage looks clean
        if initial_prediction in ("Phishing", "Malware", "Defacement") and is_clean_webpage:
            triggers.append("ML_WEBPAGE_CONFLICT")
            priority = "MEDIUM"

        # Prompt injection detected — ambiguous context
        if prompt_inj.get("prompt_injection_detected"):
            pi_confidence = prompt_inj.get("confidence", 0)
            if 0.5 <= pi_confidence <= 0.85:
                triggers.append("AMBIGUOUS_PROMPT_INJECTION")
                priority = "HIGH"

        # Single weak indicator — AI interpretation could help
        if strong_count == 1 and available_families < 3:
            triggers.append("SINGLE_WEAK_INDICATOR")
            priority = "MEDIUM"

        # Threat intel conflict
        local_correl = threat_intel.get("local_correlation", {})
        known_malicious = local_correl.get("known_malicious_in_domain", 0)
        if known_malicious > 0 and is_clean_webpage:
            triggers.append("THREAT_INTEL_WEBPAGE_CONFLICT")
            priority = "HIGH"

        # ---- Preliminary deterministic decision (identical rules to the final one) ----
        preview = None
        try:
            preview = cls.deterministic_preview(evidence_data, initial_prediction, initial_confidence)
            det_class = preview["classification"]
            independent_count = preview["independent_families"]
            has_conflict = preview["conflicting"]

            if has_conflict:
                if "EVIDENCE_CONFLICT" not in triggers:
                    triggers.append("EVIDENCE_CONFLICT")
                priority = "HIGH"
            elif preview["guard_applied"]:
                # Evidence leaned Benign but the investigation is incomplete, so the
                # final decision will be Unknown: AI interpretation of what *was*
                # collected is useful (it cannot fill the gap or confirm Benign).
                triggers.append("INCOMPLETE_EVIDENCE")
                if priority != "HIGH":
                    priority = "MEDIUM"
            elif det_class == "Unknown" or independent_count < 2:
                if "INSUFFICIENT_CORROBORATION" not in triggers:
                    triggers.append("INSUFFICIENT_CORROBORATION")
                if priority != "HIGH":
                    priority = "MEDIUM"
            elif det_class in ("Benign", "Phishing", "Malware", "Defacement") and independent_count >= 2:
                # Deterministic evidence is corroborated across 2+ independent families
                # and the investigation is complete enough to state it. If only
                # ML_WEBPAGE_CONFLICT was flagged, corroboration already resolved it.
                if not triggers or triggers == ["ML_WEBPAGE_CONFLICT"]:
                    return {
                        "ai_required": False,
                        "reason": "Deterministic evidence sufficient — AI not required",
                        "priority": "LOW",
                        "triggers": [],
                        "deterministic_preview": preview,
                        "deterministic_sufficient": True,
                    }
        except Exception as e:
            logger.warning(f"Preliminary classifier evaluation error in gatekeeper: {e}")
            if "INSUFFICIENT_CORROBORATION" not in triggers:
                triggers.append("INSUFFICIENT_CORROBORATION")

        ai_required = len(triggers) > 0

        if ai_required:
            reason = "Deterministic evidence insufficient — AI evidence analysis requested"
        else:
            reason = "Deterministic evidence sufficient — AI not required"

        logger.info(f"AIGatekeeper decision: ai_required={ai_required}, priority={priority}, triggers={triggers}")

        # When the deterministic decision already stands on its own (complete,
        # corroborated, no conflict), AI is only an extra opinion: its failure must not
        # turn that decision into "incomplete".
        deterministic_sufficient = bool(
            preview and preview["classification"] != "Unknown" and not preview["conflicting"]
            and preview["independent_families"] >= 2)
        return {
            "ai_required": ai_required,
            "reason": reason,
            "priority": priority,
            "triggers": triggers,
            "deterministic_preview": preview,
            "deterministic_sufficient": deterministic_sufficient,
        }

    @staticmethod
    def deterministic_preview(evidence_data, initial_prediction=None, initial_confidence=None):
        """What the final decision would be without AI, using the shared rules:
        FinalClassifier, FallbackOrchestrator.assess_completeness and
        NikhilService._apply_incomplete_guard (no duplicated thresholds)."""
        from User.services.nikhil.final_classifier import FinalClassifier
        from User.services.nikhil.orchestration_service import FallbackOrchestrator
        from User.services.nikhil.nikhil_service import NikhilService

        det_evidence = dict(evidence_data)
        det_evidence["ai_analysis"] = {"status": "NOT_RUN"}
        result = FinalClassifier.classify_with_corroboration(
            det_evidence, initial_prediction=initial_prediction, initial_confidence=initial_confidence)
        completeness_input = {k: v for k, v in det_evidence.items() if k != "ai_analysis"}
        complete, reasons = FallbackOrchestrator.assess_completeness(completeness_input)
        guarded = NikhilService._apply_incomplete_guard(
            result, {"investigation": {"complete": complete, "incomplete_reasons": reasons}})
        corroboration = result.get("corroboration", {})
        return {
            "raw_classification": result.get("final_classification"),
            "classification": guarded.get("final_classification"),
            "guard_applied": guarded.get("final_classification") != result.get("final_classification"),
            "independent_families": corroboration.get("independent_families", 0),
            "conflicting": bool(corroboration.get("conflicting", False)),
            "investigation_complete": complete,
            "incomplete_reasons": reasons,
        }
