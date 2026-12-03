"""
Evidence Normalizer — Standardizes output from all collectors.
"""
import time
import logging

logger = logging.getLogger(__name__)

VALID_STATUSES = {
    "SUCCESS", "UNAVAILABLE", "TIMEOUT", "ERROR", "NOT_RUN", "SKIPPED", "FAILED", "PENDING",
    "BLOCKED", "PARTIAL", "RATE_LIMITED", "CONFIGURED", "NO_MATCH", "AUTH_ERROR",
    "SKIPPED_PRIVATE_TARGET", "SKIPPED_PRIVATE_IP", "NOT_DETECTED", "DETECTED", "NOT_CHECKED",
    "REDIRECT_ERROR", "SSL_ERROR", "ACCESS_DENIED", "HTTP_ERROR",
}

_INDICATOR_FAMILIES = frozenset({
    "NETWORK", "WEBPAGE", "TEXT", "CORRELATION", "SECURITY", "URL", "DOMAIN", "IP_ADDRESS",
    "THREATFOX", "THREATFOX_IOC", "URLHAUS", "ABUSEIPDB", "REPUTATION", "SSL", "IP", "DNS",
    "PROMPT_INJECTION", "TRUSTED_DOMAIN", "SQL_HISTORY", "LOCAL_SQL", "AI",
})


def canonical_indicator_identity(indicator):
    """Remove repeated threat-intelligence wrappers without changing evidence provenance."""
    parts = [part.strip() for part in str(indicator).split(":")]
    if not parts or not parts[0]:
        return ""

    while len(parts) > 1 and parts[0].upper() == "THREAT_INTEL" \
            and parts[1].upper() == "THREAT_INTEL":
        parts.pop(0)

    if len(parts) > 1:
        family = parts[0].upper()
        value = parts[1].upper()
        if (family == "OTHER" and value.startswith("URLHAUS MALWARE INFRASTRUCTURE")) or (
                family == "THREAT_INTEL" and value.startswith("URLHAUS_MALWARE")):
            return "THREAT_INTEL:URLHAUS_MALWARE_URL"

    while len(parts) > 1 and parts[0].upper() == "THREAT_INTEL":
        if parts[1].upper() == "THREAT_INTEL" or parts[1].upper() in _INDICATOR_FAMILIES:
            parts.pop(0)
        else:
            break

    parts[0] = parts[0].upper()
    if parts[0] == "DOMAIN" and len(parts) > 1:
        parts[1] = parts[1].lower().rstrip(".")
    elif parts[0] == "IP_ADDRESS" and len(parts) > 1:
        parts[1] = parts[1].lower()
    return ":".join(parts)


class EvidenceNormalizer:
    """
    Normalizes collector outputs to a standard structure.

    IMPORTANT: UNAVAILABLE != CLEAN, NOT_RUN != CLEAN, ERROR != CLEAN
    """

    @classmethod
    def normalize(cls, collector_name, raw_evidence):
        """
        Normalize raw evidence into the standard format.

        Args:
            collector_name: str identifying the collector
            raw_evidence: dict raw output from a collector

        Returns:
            dict: {
                "collector": str,
                "status": str,
                "confidence": float,
                "evidence": list,
                "indicators": list,
                "errors": list,
                "metadata": dict,
                "timestamp": str
            }
        """
        if not isinstance(raw_evidence, dict):
            return cls._empty(collector_name, "ERROR", ["Raw evidence is not a dict"])

        status = raw_evidence.get("status", "NOT_RUN")
        if status not in VALID_STATUSES:
            status = "ERROR"

        indicators = raw_evidence.get("indicators", [])
        if not isinstance(indicators, list):
            indicators = []

        errors = []
        if raw_evidence.get("error"):
            errors.append(str(raw_evidence["error"]))

        evidence = []
        findings = raw_evidence.get("findings", []) or raw_evidence.get("network_findings", []) or raw_evidence.get("visual_findings", []) or raw_evidence.get("threat_findings", [])
        if isinstance(findings, list):
            evidence = [str(f)[:300] for f in findings[:20]]

        # Collector-specific metadata extraction
        metadata = {}
        if collector_name == "webpage":
            metadata = {
                "title": raw_evidence.get("title", ""),
                "form_count": raw_evidence.get("page_structure", {}).get("num_forms", 0),
                "has_password_form": "PASSWORD_FORM" in indicators,
                "cross_domain_forms": "CROSS_DOMAIN_FORM" in indicators,
                "http_status": raw_evidence.get("http_status"),
                "content_type": raw_evidence.get("content_type", ""),
            }
        elif collector_name == "network":
            ssl_info = raw_evidence.get("ssl", {})
            metadata = {
                "domain": raw_evidence.get("domain", ""),
                "ip": raw_evidence.get("ip_resolution", {}).get("primary_ip"),
                "reverse_dns": raw_evidence.get("ip_resolution", {}).get("reverse_dns"),
                "https": ssl_info.get("is_https", False),
                "tls_valid": ssl_info.get("verified", False),
                "certificate_valid": ssl_info.get("verified", False) and not ssl_info.get("is_expired", False),
                "is_ip_address": raw_evidence.get("is_ip_address", False),
            }
        elif collector_name == "visual":
            metadata = {
                "screenshot_reference": raw_evidence.get("screenshot_reference"),
                "title": raw_evidence.get("title", ""),
            }
        elif collector_name == "threat_intelligence":
            sources = raw_evidence.get("sources", {})
            summary = raw_evidence.get("summary", {})
            urlhaus = sources.get("urlhaus", {}) or {}
            metadata = {
                "provider": raw_evidence.get("provider"),
                "reputation": raw_evidence.get("reputation", "UNKNOWN"),
                "local_correlation": raw_evidence.get("local_correlation", {}),
                "summary": summary,
                "threatfox_status": sources.get("threatfox", {}).get("status", "NOT_RUN"),
                "threatfox_hits": sources.get("threatfox", {}).get("hits", 0),
                "urlhaus_status": urlhaus.get("status", "NOT_RUN"),
                "urlhaus_hits": urlhaus.get("hits", 0),
                "urlhaus_query_scope": urlhaus.get("query_scope"),
                "urlhaus_url_match_exact": urlhaus.get("url_match_exact", False),
                "urlhaus_query_term": urlhaus.get("query_term"),
                "urlhaus_matched_url": urlhaus.get("matched_url"),
                "urlhaus_url_status": urlhaus.get("url_status"),
                "urlhaus_url_count": urlhaus.get("url_count", 0),
                "urlhaus_urls": urlhaus.get("urls", [])[:10],
                "urlhaus_exact_query_status": (urlhaus.get("exact_url_query") or {}).get("status"),
                "urlhaus_host_query_status": (urlhaus.get("host_query") or {}).get("status"),
                "abuseipdb_status": sources.get("abuseipdb", {}).get("status", "NOT_RUN"),
                "abuseipdb_score": sources.get("abuseipdb", {}).get("abuse_confidence_score", 0),
                "abuseipdb_reports": sources.get("abuseipdb", {}).get("total_reports", 0),
                "trusted_domain_category": sources.get("trusted_domain", {}).get("category"),
                "trusted_domain_known": sources.get("trusted_domain", {}).get("is_known", False),
                "ui_summary": summary.get("threat_intel_ui_summary", "")
            }
        elif collector_name == "prompt_injection":
            metadata = {
                "status": raw_evidence.get("status", "NOT_CHECKED"),
                "detected": raw_evidence.get("prompt_injection_detected", False),
                "severity": "HIGH" if raw_evidence.get("prompt_injection_detected") else "NONE",
                "categories": raw_evidence.get("matched_patterns", []),
                "confidence": raw_evidence.get("confidence", 0.0),
                "explanation": raw_evidence.get("explanation", ""),
            }
        elif collector_name == "ai":
            metadata = {
                "provider": raw_evidence.get("provider"),
                "model": raw_evidence.get("model"),
                "assessment": raw_evidence.get("assessment"),
                "ai_confidence": raw_evidence.get("confidence", 0.0),
            }

        return {
            "collector": collector_name,
            "status": status,
            "confidence": 0.0,  # Individual collector confidence — calculated by corroboration
            "evidence": evidence,
            "indicators": indicators,
            "errors": errors,
            "metadata": metadata,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ")
        }

    @classmethod
    def _empty(cls, collector_name, status="NOT_RUN", errors=None):
        return {
            "collector": collector_name,
            "status": status,
            "confidence": 0.0,
            "evidence": [],
            "indicators": [],
            "errors": errors or [],
            "metadata": {},
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ")
        }

    @classmethod
    def build_ai_input(cls, initial_ml, normalized_evidence):
        """
        Build compact, safe AI input from normalized evidence.
        Never includes secrets, keys, cookies, or raw HTML.

        Args:
            initial_ml: dict with initial ML prediction info
            normalized_evidence: dict of normalized collector outputs

        Returns:
            dict: Safe, bounded evidence payload for AI
        """
        import os
        max_snippets = int(os.environ.get('MAX_AI_SNIPPETS', '8'))

        webpage_norm = normalized_evidence.get("webpage", {})
        network_norm = normalized_evidence.get("network", {})
        visual_norm = normalized_evidence.get("visual", {})
        threat_norm = normalized_evidence.get("threat_intelligence", {})
        prompt_norm = normalized_evidence.get("prompt_injection", {})

        initial_ml_payload = {
            "class": initial_ml.get("class") or initial_ml.get("prediction", "Unknown"),
            "confidence": initial_ml.get("confidence", 0.0),
        }
        if "pari_features" in initial_ml and isinstance(initial_ml["pari_features"], dict):
            pari_f = initial_ml["pari_features"]
            initial_ml_payload["pari_features"] = {
                "url_len": pari_f.get("url_len"),
                "letters_count": pari_f.get("letters_count"),
                "digits_count": pari_f.get("digits_count"),
                "special_chars_count": pari_f.get("special_chars_count"),
                "shortened": pari_f.get("shortened"),
                "abnormal_url": pari_f.get("abnormal_url"),
                "secure_http": pari_f.get("secure_http"),
                "have_ip": pari_f.get("have_ip"),
                "url_region": pari_f.get("url_region"),
                "root_domain": pari_f.get("root_domain"),
            }

        return {
            "initial_ml": initial_ml_payload,
            "webpage": {
                "status": webpage_norm.get("status", "NOT_RUN"),
                "title": webpage_norm.get("metadata", {}).get("title", "")[:200],
                "forms": webpage_norm.get("metadata", {}).get("form_count", 0),
                "credential_inputs": 1 if webpage_norm.get("metadata", {}).get("has_password_form") else 0,
                "cross_domain_forms": 1 if webpage_norm.get("metadata", {}).get("cross_domain_forms") else 0,
                "indicators": webpage_norm.get("indicators", [])[:max_snippets],
                "snippets": webpage_norm.get("evidence", [])[:max_snippets],
            },
            "network": {
                "status": network_norm.get("status", "NOT_RUN"),
                "https": network_norm.get("metadata", {}).get("https", False),
                "tls_valid": network_norm.get("metadata", {}).get("tls_valid", False),
                "certificate_valid": network_norm.get("metadata", {}).get("certificate_valid", False),
                "ip": network_norm.get("metadata", {}).get("ip"),
                "reverse_dns": network_norm.get("metadata", {}).get("reverse_dns"),
            },
            "threat_intelligence": {
                "status": threat_norm.get("status", "NOT_RUN"),
                "reputation": threat_norm.get("metadata", {}).get("reputation", "UNKNOWN"),
                "threatfox": {
                    "status": threat_norm.get("metadata", {}).get("threatfox_status", "NOT_RUN"),
                    "hits": threat_norm.get("metadata", {}).get("threatfox_hits", 0),
                },
                "urlhaus": {
                    "status": threat_norm.get("metadata", {}).get("urlhaus_status", "NOT_RUN"),
                    "hits": threat_norm.get("metadata", {}).get("urlhaus_hits", 0),
                    "query_scope": threat_norm.get("metadata", {}).get("urlhaus_query_scope"),
                    "url_match_exact": threat_norm.get("metadata", {}).get("urlhaus_url_match_exact", False),
                    "query_term": threat_norm.get("metadata", {}).get("urlhaus_query_term"),
                    "matched_url": threat_norm.get("metadata", {}).get("urlhaus_matched_url"),
                    "url_status": threat_norm.get("metadata", {}).get("urlhaus_url_status"),
                    "url_count": threat_norm.get("metadata", {}).get("urlhaus_url_count", 0),
                    "urls": threat_norm.get("metadata", {}).get("urlhaus_urls", []),
                    "exact_url_query_status": threat_norm.get("metadata", {}).get(
                        "urlhaus_exact_query_status"),
                    "host_query_status": threat_norm.get("metadata", {}).get(
                        "urlhaus_host_query_status"),
                },
                "abuseipdb": {
                    "status": threat_norm.get("metadata", {}).get("abuseipdb_status", "NOT_RUN"),
                    "abuse_confidence_score": threat_norm.get("metadata", {}).get("abuseipdb_score", 0),
                    "reports": threat_norm.get("metadata", {}).get("abuseipdb_reports", 0),
                },
                "trusted_domain": {
                    "category": threat_norm.get("metadata", {}).get("trusted_domain_category"),
                    "verified": threat_norm.get("metadata", {}).get("trusted_domain_known", False),
                },
                "known_indicators": threat_norm.get("indicators", [])[:5],
            },
            "prompt_injection": {
                "status": prompt_norm.get("status", "NOT_CHECKED"),
                "detected": prompt_norm.get("metadata", {}).get("detected", False),
                "severity": prompt_norm.get("metadata", {}).get("severity", "NONE"),
                "categories": prompt_norm.get("metadata", {}).get("categories", [])[:5],
                "explanation": prompt_norm.get("metadata", {}).get("explanation", "")[:300],
            },
            "visual": {
                "status": visual_norm.get("status", "NOT_RUN"),
                "findings": visual_norm.get("evidence", [])[:5],
            }
        }
