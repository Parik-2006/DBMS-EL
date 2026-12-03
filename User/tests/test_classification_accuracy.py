"""Accuracy regressions for exact threat matches and corroborated classifications."""

import os
from unittest import mock

from django.test import SimpleTestCase

from User.services.nikhil.evidence_normalizer import EvidenceNormalizer
from User.services.nikhil.final_classifier import FinalClassifier
from User.services.nikhil.threat_intel import ThreatIntelService
from User.services.nikhil.urlhaus_provider import URLhausProvider


class URLhausParsingTests(SimpleTestCase):
    def _response(self, body):
        response = mock.MagicMock(status_code=200)
        response.json.return_value = body
        return response

    def test_exact_url_response_is_tagged_with_record_provenance(self):
        provider = URLhausProvider(api_key="fixture-key")
        body = {
            "query_status": "ok", "id": "123", "url": "https://bad.example/drop.exe",
            "host": "bad.example", "url_status": "online", "date_added": "2026-01-01",
            "threat": "malware_download", "tags": ["exe"],
            "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/",
        }

        result = provider._parse_response(self._response(body), "https://bad.example/drop.exe", True)

        self.assertEqual(result["status"], "SUCCESS")
        self.assertEqual(result["query_scope"], "url")
        self.assertTrue(result["url_match_exact"])
        self.assertEqual(result["matched_url"], body["url"])
        self.assertEqual(result["record"]["id"], "123")
        self.assertEqual(result["url_status"], "online")

    def test_positive_url_response_with_different_path_is_not_a_match(self):
        provider = URLhausProvider(api_key="fixture-key")
        body = {
            "query_status": "ok", "url": "http://example.com/test_drop_check",
            "url_status": "offline", "threat": "malware_download",
        }

        result = provider._parse_response(self._response(body), "https://example.com/", True)

        self.assertEqual(result["status"], "ERROR")
        self.assertEqual(result["hits"], 0)
        self.assertFalse(result.get("url_match_exact", False))
        self.assertEqual(result["reported_url"], "http://example.com/test_drop_check")

    def test_host_response_remains_host_scoped_and_preserves_listed_urls(self):
        provider = URLhausProvider(api_key="fixture-key")
        body = {
            "query_status": "ok", "host": "example.com", "url_count": "6",
            "urls": [{"id": "3949568", "url": "http://example.com/test_drop_check",
                      "url_status": "offline", "threat": "malware_download",
                      "date_added": "2026-10-13 14:15:06 UTC", "tags": ["cowrie"]}],
        }

        result = provider._parse_response(self._response(body), "example.com", False)

        self.assertEqual(result["status"], "SUCCESS")
        self.assertEqual(result["query_scope"], "host")
        self.assertFalse(result["url_match_exact"])
        self.assertEqual(result["url_count"], 6)
        self.assertEqual(result["urls"][0]["url_status"], "offline")


class ClassificationFixtureTests(SimpleTestCase):
    def test_host_association_is_context_only_and_not_an_exact_url_finding(self):
        threatfox = mock.Mock()
        threatfox.lookup_ioc.return_value = {"status": "NO_MATCH", "hits": 0, "matches": []}
        urlhaus = mock.Mock()
        urlhaus.lookup_url.return_value = {
            "status": "NO_MATCH", "hits": 0, "query_scope": "url", "query_term": "https://example.com/",
        }
        urlhaus.lookup_host.return_value = {
            "status": "SUCCESS", "hits": 1, "query_scope": "host", "url_match_exact": False,
            "query_term": "example.com", "reported_host": "example.com", "url_count": 6,
            "urls": [{"url": "http://example.com/test_drop_check", "url_status": "offline"}],
        }
        abuseipdb = mock.Mock()
        trusted = mock.Mock()
        trusted.lookup_domain.return_value = {"is_known": False, "verified": False}
        trusted.extract_url_features.return_value = {}
        service = ThreatIntelService(threatfox=threatfox, urlhaus=urlhaus, abuseipdb=abuseipdb,
                                     trusted_domains=trusted)
        local_history = {"status": "SUCCESS", "known_malicious_in_domain": 0, "historical_indicators": []}

        with mock.patch.object(ThreatIntelService, "_check_local_sql", return_value=local_history):
            result = service.analyze_threat_intel("https://example.com/", domain="example.com")

        self.assertFalse(result["summary"]["known_malware_url"])
        self.assertTrue(result["summary"]["known_malicious_host"])
        self.assertIn("submitted URL was not an exact match",
                      result["summary"]["threat_intel_ui_summary"])
        self.assertNotIn("malicious indicator(s) found", result["summary"]["threat_intel_ui_summary"])
        self.assertEqual(result["sources"]["urlhaus"]["exact_url_query"]["status"], "NO_MATCH")
        self.assertEqual(result["sources"]["urlhaus"]["query_scope"], "host")
        self.assertIn("did not exactly match", result["threat_findings"][0])

        classified = FinalClassifier.classify("Unknown", 0.5, {
            "webpage": {"status": "UNAVAILABLE"},
            "network": {"status": "UNAVAILABLE"},
            "visual": {"status": "UNAVAILABLE"},
            "threat_intelligence": result,
            "prompt_injection": {"status": "NOT_CHECKED"},
        })
        self.assertEqual(classified["final_classification"], "Unknown")
        self.assertEqual(classified["corroboration"]["all_scores"]["Malware"], 1.0)
        self.assertIn("THREAT_INTEL:URLHAUS_HOST_ASSOCIATED", classified["threat_indicators"])
        self.assertNotIn("THREAT_INTEL:URLHAUS_MALWARE_URL", classified["threat_indicators"])

    def test_labelled_control_fixtures_require_current_correlated_evidence(self):
        cases = {
            "Benign": {
                "url_legitimacy": {"is_known": True, "verified": True, "category": "Technology"},
                "webpage": {"status": "SUCCESS", "indicators": [], "page_structure": {"num_tags": 20}},
                "network": {"status": "SUCCESS", "ssl": {"verified": True},
                            "ip_resolution": {"primary_ip": "93.184.216.34"}},
            },
            "Phishing": {
                "url_legitimacy": {"url_features": {"credential_path": True}},
                "webpage": {"status": "SUCCESS", "indicators": ["PASSWORD_FORM", "CROSS_DOMAIN_FORM"]},
            },
            "Malware": {
                "webpage": {"status": "SUCCESS", "indicators": ["SUSPICIOUS_DOWNLOAD"]},
                "network": {"status": "SUCCESS", "is_ip_address": True, "ssl": {}},
            },
        }
        # A single text family and an AI interpretation do not establish defacement.
        cases["Defacement"] = {
            "webpage": {"status": "SUCCESS", "indicators": ["DEFACEMENT_TEXT"]},
            "ai_analysis": {"status": "SUCCESS", "assessment": "LIKELY_DEFACEMENT", "confidence": 0.99},
        }

        expected = {"Benign": "Benign", "Phishing": "Phishing", "Malware": "Malware",
                    "Defacement": "Unknown"}
        for label, fixture in cases.items():
            evidence = {
                "webpage": fixture.get("webpage", {"status": "UNAVAILABLE"}),
                "network": fixture.get("network", {"status": "UNAVAILABLE"}),
                "visual": {"status": "UNAVAILABLE"},
                "threat_intelligence": {
                    "status": "SUCCESS",
                    "trusted_domain": fixture.get("url_legitimacy", {}),
                    "url_features": fixture.get("url_legitimacy", {}).get("url_features", {}),
                    "sources": {"urlhaus": {"status": "NO_MATCH", "hits": 0}},
                },
                "prompt_injection": {"status": "NOT_DETECTED", "prompt_injection_detected": False},
                "ai_analysis": fixture.get("ai_analysis", {"status": "NOT_RUN"}),
            }
            with self.subTest(label=label):
                actual = FinalClassifier.classify(label, 0.99 if label == "Defacement" else 0.5, evidence)
                self.assertEqual(actual["final_classification"], expected[label])

    def test_historical_ip_and_ai_do_not_create_current_malware_verdicts(self):
        evidence = {
            "webpage": {"status": "UNAVAILABLE"},
            "network": {"status": "SUCCESS", "ssl": {"verified": True}},
            "visual": {"status": "UNAVAILABLE"},
            "threat_intelligence": {
                "status": "SUCCESS",
                "local_correlation": {
                    "known_malicious_in_domain": 8,
                    "ip_history": {"seen": True, "co_hosted_domains": ["other.example"]},
                    "historical_indicators": [{"type": "DOMAIN", "value": "known-bad.example"}],
                },
                "sources": {
                    "urlhaus": {"status": "NO_MATCH", "hits": 0},
                    "abuseipdb": {"status": "SUCCESS", "abuse_confidence_score": 95, "total_reports": 100},
                },
            },
            "prompt_injection": {"status": "NOT_CHECKED"},
            "ai_analysis": {"status": "SUCCESS", "assessment": "LIKELY_MALWARE", "confidence": 1.0},
        }

        result = FinalClassifier.classify("Malware", 0.99, evidence)

        self.assertEqual(result["final_classification"], "Unknown")
        self.assertEqual(result["corroboration"]["independent_families"], 1)
        self.assertEqual(result["corroboration"]["all_scores"]["Malware"], 2.0)
        self.assertEqual(result["corroboration"]["all_scores"]["Phishing"], 1.5)
        self.assertNotIn("CORRELATION:HISTORICAL_MALICIOUS_DOMAIN", result["threat_indicators"])

    def test_ai_interpretation_cannot_change_class_scores(self):
        evidence = {
            "webpage": {"status": "SUCCESS", "indicators": ["DEFACEMENT_TEXT"]},
            "network": {"status": "UNAVAILABLE"},
            "visual": {"status": "UNAVAILABLE"},
            "threat_intelligence": {"status": "UNAVAILABLE"},
            "prompt_injection": {"status": "NOT_CHECKED"},
        }
        neutral = FinalClassifier.classify("Unknown", 0.5, evidence)
        evidence["ai_analysis"] = {"status": "SUCCESS", "assessment": "LIKELY_MALWARE", "confidence": 1.0}
        interpreted = FinalClassifier.classify("Unknown", 0.5, evidence)

        self.assertEqual(neutral["final_classification"], "Unknown")
        self.assertEqual(interpreted["final_classification"], "Unknown")
        self.assertEqual(neutral["corroboration"]["all_scores"], interpreted["corroboration"]["all_scores"])

    def test_ai_provider_manager_fails_over_within_free_provider_limit(self):
        from User.services.nikhil.ai_provider_manager import AIProviderManager

        def provider(name, outcome):
            return mock.Mock(
                PROVIDER_NAME=name, model=f"{name}-free", is_allowed=mock.Mock(return_value=True),
                analyze=mock.Mock(return_value=outcome),
            )

        first = provider("gemini", {"status": "INVALID_RESPONSE", "latency_ms": 1})
        second = provider("openrouter", {
            "status": "SUCCESS", "latency_ms": 2, "assessment": "INCONCLUSIVE", "confidence": 0.5,
        })
        manager = AIProviderManager()
        manager.providers = [first, second]
        manager.MAX_PROVIDER_ATTEMPTS = 2

        result = manager.analyze_with_failover({"fixture": "controlled"})

        self.assertEqual(result["status"], "SUCCESS")
        self.assertEqual(result["provider"], "openrouter")
        self.assertEqual(result["provider_attempts"], 2)
        self.assertEqual([entry["status"] for entry in result["attempt_log"]], ["INVALID_RESPONSE", "SUCCESS"])
        self.assertLessEqual(result["provider_attempts"], 2)

    def test_classifier_reports_all_seven_evidence_families(self):
        result = FinalClassifier.classify("Unknown", 0.5, {})
        self.assertEqual(set(result["evidence_breakdown"]), {
            "url_legitimacy", "webpage", "network", "visual", "threat_intelligence",
            "prompt_injection", "ai",
        })

    def test_exact_urlhaus_provenance_survives_evidence_normalization(self):
        normalized = EvidenceNormalizer.normalize("threat_intelligence", {
            "status": "SUCCESS",
            "sources": {"urlhaus": {
                "status": "SUCCESS", "hits": 1, "query_scope": "url", "url_match_exact": True,
                "query_term": "https://bad.example/drop.exe", "matched_url": "https://bad.example/drop.exe",
                "url_status": "offline", "exact_url_query": {"status": "SUCCESS"},
                "host_query": {"status": "NOT_RUN"},
            }},
            "summary": {},
        })

        ai_payload = EvidenceNormalizer.build_ai_input(
            {"class": "Unknown", "confidence": 0.5}, {"threat_intelligence": normalized})
        self.assertEqual(ai_payload["threat_intelligence"]["urlhaus"]["query_scope"], "url")
        self.assertTrue(ai_payload["threat_intelligence"]["urlhaus"]["url_match_exact"])
        self.assertEqual(ai_payload["threat_intelligence"]["urlhaus"]["matched_url"],
                         "https://bad.example/drop.exe")
