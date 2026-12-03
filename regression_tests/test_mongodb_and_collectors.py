"""MongoDB connection handling, collector time limits and orchestration."""
import os
import socket
import threading
import time
import unittest
from unittest import mock

from django.conf import settings

if not settings.DATABASES['default']['ENGINE'].endswith('sqlite3'):
    raise unittest.SkipTest('Run with --settings=MaliciousBot.settings_test (isolated SQLite).')

from django.test import SimpleTestCase, override_settings  # noqa: E402
from pymongo.errors import ConfigurationError, ServerSelectionTimeoutError  # noqa: E402

from User.db_manager import set_current_db, reset_current_db, get_current_db  # noqa: E402
from User.security import outbound  # noqa: E402
from User.services.nikhil import mongodb_repository as mr  # noqa: E402
from User.services.nikhil.mongodb_repository import MongoDBRepository  # noqa: E402
from User.services.nikhil.network_analyzer import NetworkAnalyzer  # noqa: E402
from User.services.nikhil.webpage_analyzer import WebpageAnalyzer  # noqa: E402
from User.services.nikhil.orchestration_service import FallbackOrchestrator  # noqa: E402
from User.services.nikhil.nikhil_service import NikhilService  # noqa: E402

from .fixtures import LocalFixtureServer, FakeCollection, evidence_bundle, FIXTURE_URL  # noqa: E402

FAKE_URI = 'mongodb+srv://fixture-user:fixture-pass@cluster0.fixture.invalid/db'


class MongoTestBase(SimpleTestCase):
    def setUp(self):
        mr.reset_shared_clients()
        MongoDBRepository._fallback_cache.clear()
        patcher = mock.patch.dict(os.environ, {'MONGODB_URI': FAKE_URI})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(mr.reset_shared_clients)


class MongoConnectionTests(MongoTestBase):
    def test_unreachable_cluster_is_attempted_once_then_backed_off(self):
        """Many repository constructions in one investigation -> one connection attempt."""
        with mock.patch.object(mr.pymongo, 'MongoClient',
                               side_effect=ConfigurationError('The DNS operation timed out')) as client_cls:
            started = time.perf_counter()
            repos = [MongoDBRepository() for _ in range(5)]
            elapsed = time.perf_counter() - started
        self.assertEqual(client_cls.call_count, 1)
        self.assertTrue(all(not r.is_available() for r in repos))
        self.assertLess(elapsed, 0.5)
        status = mr.connection_status()
        self.assertFalse(status['available'])
        self.assertEqual(status['last_error'], 'ConfigurationError')
        self.assertGreater(status['retry_in_seconds'], 0)
        self.assertNotIn('fixture-pass', repr(status))

    def test_retry_after_backoff_window_and_exponential_growth(self):
        with mock.patch.object(mr.pymongo, 'MongoClient', side_effect=ConfigurationError('x')) as client_cls:
            MongoDBRepository()
            # Simulate the back-off window having elapsed.
            mr._client_failures[FAKE_URI]['at'] -= mr._backoff_for(1) + 1
            MongoDBRepository()
            self.assertEqual(client_cls.call_count, 2)
            self.assertEqual(mr._client_failures[FAKE_URI]['count'], 2)
            self.assertEqual(mr._backoff_for(2), min(mr._BACKOFF_MAX_SECONDS, 2 * mr._BACKOFF_BASE_SECONDS))

    def test_successful_client_is_shared(self):
        fake_client = mock.MagicMock()
        with mock.patch.object(mr.pymongo, 'MongoClient', return_value=fake_client) as client_cls:
            repos = [MongoDBRepository() for _ in range(4)]
        self.assertEqual(client_cls.call_count, 1)
        fake_client.admin.command.assert_called_once_with('ping')
        self.assertTrue(all(r.is_available() for r in repos))

    def test_tls_verification_is_never_disabled_and_timeouts_bounded(self):
        kwargs = mr._client_kwargs()
        for insecure in ('tlsInsecure', 'tlsAllowInvalidCertificates', 'tlsAllowInvalidHostnames', 'ssl_cert_reqs'):
            self.assertNotIn(insecure, kwargs)
        self.assertIn('tlsCAFile', kwargs)
        self.assertLessEqual(kwargs['serverSelectionTimeoutMS'], 5000)
        self.assertLessEqual(kwargs['connectTimeoutMS'], 5000)

    def test_operation_failure_marks_cluster_unreachable(self):
        fake_client = mock.MagicMock()
        failing = FakeCollection(fail_with=ServerSelectionTimeoutError('no servers'))
        fake_client.__getitem__.return_value.__getitem__.return_value = failing
        with mock.patch.object(mr.pymongo, 'MongoClient', return_value=fake_client) as client_cls:
            repo = MongoDBRepository()
            self.assertTrue(repo.is_available())
            ref = repo.store_evidence({'scan_id': 7}, tenant_id='guest')
            self.assertEqual(repo.forensic_status(), 'CACHE_ONLY')
            self.assertFalse(MongoDBRepository.is_durable_reference(ref))
            # Next repository in the same investigation does not reconnect.
            self.assertFalse(MongoDBRepository().is_available())
            self.assertEqual(client_cls.call_count, 1)


class MongoPersistenceTests(MongoTestBase):
    def test_cache_only_is_not_reported_as_stored(self):
        with mock.patch.object(mr.pymongo, 'MongoClient', side_effect=ConfigurationError('x')):
            repo = MongoDBRepository()
        ref = repo.store_evidence({'scan_id': 11}, tenant_id='guest')
        self.assertEqual(ref, 'local-cache:guest:11')
        self.assertFalse(MongoDBRepository.is_durable_reference(ref))
        self.assertFalse(repo.last_store_durable)
        self.assertEqual(repo.forensic_status(), 'CACHE_ONLY')

    def test_durable_store_uses_tenant_scoped_filter(self):
        coll = FakeCollection()
        repo = MongoDBRepository(collection=coll)
        ref = repo.store_evidence({'scan_id': 5, 'webpage': {'response_headers': {'Set-Cookie': 'sid=abc'}}},
                                  tenant_id='user:1')
        self.assertTrue(repo.last_store_durable)
        self.assertEqual(repo.forensic_status(), 'STORED')
        self.assertTrue(MongoDBRepository.is_durable_reference(ref))
        self.assertEqual(coll.filters[0], {'tenant_id': 'user:1', 'scan_id': 5})
        stored = coll.docs[('user:1', 5)]
        self.assertEqual(stored['webpage']['response_headers']['Set-Cookie'], '[REDACTED]')

    def test_cache_is_tenant_isolated(self):
        with mock.patch.object(mr.pymongo, 'MongoClient', side_effect=ConfigurationError('x')):
            repo = MongoDBRepository()
        repo.store_evidence({'scan_id': 5, 'owner': 'A'}, tenant_id='user:1')
        repo.store_evidence({'scan_id': 5, 'owner': 'B'}, tenant_id='user:2')
        self.assertEqual(repo.get_evidence(5, tenant_id='user:1')['owner'], 'A')
        self.assertEqual(repo.get_evidence(5, tenant_id='user:2')['owner'], 'B')
        self.assertIsNone(repo.get_evidence(5, tenant_id='guest'))

    def test_evidence_without_server_derived_tenant_is_refused(self):
        # Phase 1 contract: the repository never guesses ownership; callers pass the
        # server-derived tenant explicitly (the orchestrator derives it from the
        # request's database alias -- see OrchestratorTests).
        with mock.patch.object(mr.pymongo, 'MongoClient', side_effect=ConfigurationError('x')):
            repo = MongoDBRepository()
        with self.assertRaises(ValueError):
            repo.store_evidence({'scan_id': 9, 'owner': 'user42'})
        repo.store_evidence({'scan_id': 9, 'owner': 'user42'}, tenant_id='user:42')
        self.assertEqual(repo.get_evidence(9, tenant_id='user:42')['tenant_id'], 'user:42')
        self.assertIsNone(repo.get_evidence(9, tenant_id='guest'))  # guest cannot read user 42's evidence

    def test_invalid_tenant_rejected(self):
        repo = MongoDBRepository(collection=FakeCollection())
        with self.assertRaises(ValueError):
            repo.store_evidence({'scan_id': 1}, tenant_id='user:abc')


class NetworkAnalyzerTimeoutTests(SimpleTestCase):
    def test_dns_is_bounded_without_touching_global_socket_timeout(self):
        observed = []
        release = threading.Event()

        def hanging_resolver(host, port):
            observed.append(socket.getdefaulttimeout())
            release.wait(10)
            raise OSError('fixture')

        self.assertIsNone(socket.getdefaulttimeout())
        outbound.set_resolver(hanging_resolver)
        self.addCleanup(outbound.set_resolver, None)
        with mock.patch.object(NetworkAnalyzer, 'DNS_TIMEOUT', 0.5), \
                mock.patch.object(NetworkAnalyzer, '_inspect_ssl_certificate'):
            started = time.perf_counter()
            evidence = NetworkAnalyzer.analyze_network('http://fixture.invalid/')
            elapsed = time.perf_counter() - started
        release.set()
        self.assertLess(elapsed, 2.0)
        self.assertEqual(evidence['ip_resolution']['error'], 'dns_timeout')
        self.assertTrue(evidence['ip_resolution']['timed_out'])
        # The process-wide default socket timeout was never changed (it previously leaked
        # a 3 s timeout onto every socket created meanwhile, incl. dev-server connections).
        self.assertEqual(observed, [None])
        self.assertIsNone(socket.getdefaulttimeout())

    def test_concurrent_investigations_never_change_global_socket_timeout(self):
        """Many simultaneous network collections leave socket.getdefaulttimeout() untouched."""
        outbound.set_resolver(lambda host, port: (time.sleep(0.05), ['93.184.216.34'])[1])
        self.addCleanup(outbound.set_resolver, None)
        seen = []
        stop = threading.Event()

        def watch():
            while not stop.is_set():
                seen.append(socket.getdefaulttimeout())
                time.sleep(0.005)

        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()
        with mock.patch.object(outbound, 'safe_request', side_effect=outbound.OutboundError('timeout', 'fixture')), \
                mock.patch('User.services.nikhil.network_analyzer.socket.gethostbyaddr',
                           side_effect=OSError('no PTR (fixture)')), \
                mock.patch.object(NetworkAnalyzer, '_inspect_ssl_certificate'):
            threads = [threading.Thread(target=NetworkAnalyzer.analyze_network,
                                        args=(f'http://site{i}.example.com/',)) for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(5)
        stop.set()
        watcher.join(1)
        self.assertTrue(seen)
        self.assertEqual(set(seen), {None})


class WebpageAnalyzerDeadlineTests(SimpleTestCase):
    def test_timeout_preserves_transport_phase(self):
        timeout_cases = (
            ('timeout', 'connect_timeout', 'connection establishment deadline exceeded'),
            ('timeout', 'read_timeout', 'response read deadline exceeded'),
            ('dns_timeout', '', 'DNS resolution deadline exceeded'),
        )
        for reason, detail, expected_cause in timeout_cases:
            with self.subTest(expected_cause=expected_cause), \
                    mock.patch.object(outbound, 'safe_request',
                                      side_effect=outbound.OutboundError(reason, detail)):
                evidence = WebpageAnalyzer.analyze_webpage('https://www.example.com/')
            self.assertEqual(evidence['status'], 'TIMEOUT')
            self.assertEqual(evidence['timeout_cause'], expected_cause)

    def test_slow_drip_response_is_cut_off_by_total_deadline(self):
        with LocalFixtureServer() as server, server.routed_to_fixture(), \
                mock.patch.object(WebpageAnalyzer, 'MAX_FETCH_SECONDS', 1.5):
            started = time.perf_counter()
            evidence = WebpageAnalyzer.analyze_webpage(FIXTURE_URL + '/drip')
            elapsed = time.perf_counter() - started
        self.assertEqual(evidence['status'], 'TIMEOUT')
        self.assertEqual(evidence['http_status'], 200)  # header evidence preserved
        self.assertLess(elapsed, 5.0)

    def test_normal_page_still_succeeds(self):
        with LocalFixtureServer() as server, server.routed_to_fixture():
            evidence = WebpageAnalyzer.analyze_webpage(FIXTURE_URL + '/')
        self.assertEqual(evidence['status'], 'SUCCESS')

    def test_compressed_page_is_decoded(self):
        with LocalFixtureServer() as server, server.routed_to_fixture():
            evidence = WebpageAnalyzer.analyze_webpage(FIXTURE_URL + '/gzip')
        self.assertEqual(evidence['status'], 'SUCCESS')
        self.assertIn('Compressed Welcome', str(evidence))

    def test_loopback_target_is_blocked_by_outbound_policy(self):
        # The SSRF policy stays active: the real loopback fixture URL is refused.
        with LocalFixtureServer() as server:
            evidence = WebpageAnalyzer.analyze_webpage(server.base_url + '/')
        self.assertEqual(evidence['status'], 'BLOCKED')


class AnalysisStatusRegressionTests(SimpleTestCase):
    def test_html_fixture_collects_metadata_forms_scripts_and_links(self):
        html = (
            '<html><head><title>Fixture Login</title>'
            '<meta name="description" content="Sign in">'
            '<script src="/static/login.js"></script></head>'
            '<body><form action="https://collector.example.net/submit">'
            '<input type="password" name="password"></form>'
            '<a href="/download.exe">Download</a></body></html>'
        )
        evidence = WebpageAnalyzer.analyze_html_fixture(html, 'https://example.com/login')
        self.assertEqual(evidence['title'], 'Fixture Login')
        self.assertEqual(evidence['metadata']['description'], 'Sign in')
        self.assertEqual(evidence['page_structure']['num_forms'], 1)
        self.assertTrue(evidence['forms'][0]['is_cross_domain'])
        self.assertEqual(evidence['script_references'][0]['src'], '/static/login.js')
        self.assertEqual(evidence['links'], ['https://example.com/download.exe'])
        self.assertIn('PASSWORD_FORM', evidence['indicators'])
        self.assertIn('CROSS_DOMAIN_FORM', evidence['indicators'])
        self.assertIn('SUSPICIOUS_DOWNLOAD', evidence['indicators'])

    def test_prompt_injection_status_distinguishes_unavailable_and_not_checked(self):
        from User.services.nikhil.prompt_injection import PromptInjectionDetector

        unavailable = PromptInjectionDetector.detect_prompt_injection({
            'status': 'TIMEOUT', 'visible_text': '',
        })
        not_checked = PromptInjectionDetector.detect_prompt_injection({'status': 'NOT_RUN'})
        not_detected = PromptInjectionDetector.detect_prompt_injection({
            'status': 'SUCCESS', 'visible_text': 'Welcome to the documentation.',
        })

        self.assertEqual(unavailable['status'], 'UNAVAILABLE')
        self.assertFalse(unavailable['prompt_injection_detected'])
        self.assertNotIn('No prompt-injection', unavailable['explanation'])
        self.assertEqual(not_checked['status'], 'NOT_CHECKED')
        self.assertEqual(not_detected['status'], 'NOT_DETECTED')

    def test_classifier_does_not_count_unavailable_or_not_run_as_coverage(self):
        from User.services.nikhil.final_classifier import FinalClassifier

        result = FinalClassifier.classify('Unknown', 0.4, {
            'prompt_injection': {'status': 'UNAVAILABLE', 'prompt_injection_detected': False},
            'ai_analysis': {'status': 'NOT_RUN'},
        })
        self.assertEqual(result['corroboration']['coverage'], 0)
        self.assertEqual(
            result['evidence_breakdown']['prompt_injection'],
            ['Prompt-injection analysis: UNAVAILABLE'])

    def test_failed_webpage_makes_investigation_incomplete(self):
        complete, reasons = FallbackOrchestrator.assess_completeness({
            'webpage': {'status': 'FAILED'},
        })
        self.assertFalse(complete)
        self.assertIn('webpage: FAILED', reasons)

    def test_indicator_identity_removes_recursive_historical_prefixes(self):
        from User.services.nikhil.evidence_normalizer import canonical_indicator_identity

        self.assertEqual(
            canonical_indicator_identity(
                'THREAT_INTEL:THREAT_INTEL:NETWORK:SSL_VERIFICATION_FAILED'),
            'NETWORK:SSL_VERIFICATION_FAILED')
        self.assertEqual(
            canonical_indicator_identity('THREAT_INTEL:URLHAUS_MALWARE:example.com'),
            'THREAT_INTEL:URLHAUS_MALWARE_URL')
        self.assertEqual(
            canonical_indicator_identity('THREAT_INTEL:THREAT_INTEL:URLHAUS_MALWARE:example.com'),
            'THREAT_INTEL:URLHAUS_MALWARE_URL')
        self.assertEqual(
            canonical_indicator_identity('OTHER:URLhaus malware infrastructure (malware_download)'),
            'THREAT_INTEL:URLHAUS_MALWARE_URL')
        self.assertEqual(
            canonical_indicator_identity('DOMAIN:Example.COM.'),
            'DOMAIN:example.com')

    def test_historical_and_ai_evidence_do_not_inflate_current_corroboration(self):
        from User.services.nikhil.final_classifier import FinalClassifier

        evidence = {
            'threat_intelligence': {
                'status': 'SUCCESS',
                'local_correlation': {'known_malicious_in_domain': 3},
                'sources': {'urlhaus': {
                    'status': 'SUCCESS', 'hits': 1, 'query_scope': 'url',
                    'url_match_exact': True, 'matched_url': 'https://bad.example/drop.exe',
                    'threat': 'malware',
                }},
                'summary': {'positive_hits': 1},
            },
            'ai_analysis': {
                'status': 'SUCCESS', 'provider': 'fixture', 'assessment': 'LIKELY_MALWARE',
                'confidence': 0.8, 'supporting_evidence': ['URLhaus record'],
            },
        }
        result = FinalClassifier.classify('Unknown', 0.4, evidence)

        self.assertEqual(result['final_classification'], 'Unknown')
        self.assertEqual(result['corroboration']['all_scores']['Malware'], 3.5)
        self.assertEqual(result['corroboration']['families_used'], ['THREAT_INTEL'])
        self.assertEqual(result['corroboration']['independent_families'], 1)
        self.assertEqual(result['corroboration']['coverage'], 1)
        self.assertNotIn('CORRELATION:HISTORICAL_MALICIOUS_DOMAIN', result['threat_indicators'])
        self.assertTrue(any('not independently scored' in item
                            for item in result['evidence_breakdown']['ai']))


class VisualAnalyzerErrorTests(SimpleTestCase):
    def test_browser_exception_details_are_retained(self):
        from User.services.nikhil.visual_analyzer import VisualAnalyzer

        fake_browser = mock.MagicMock()
        fake_browser.new_context.return_value.new_page.return_value.goto.side_effect = (
            RuntimeError('navigation timeout exceeded'))
        fake_playwright = mock.MagicMock()
        fake_playwright.chromium.launch.return_value = fake_browser

        with override_settings(VISUAL_ANALYSIS_ENABLED=True), \
                mock.patch('playwright.sync_api.sync_playwright') as sync_playwright, \
                mock.patch.object(outbound, 'validate_url'), \
                mock.patch.object(VisualAnalyzer, 'screenshot_location',
                                  return_value=('not-written.png', '/media/not-written.png')):
            sync_playwright.return_value.__enter__.return_value = fake_playwright
            evidence = VisualAnalyzer.analyze_visual(
                'https://example.com/', scan_id=10, tenant_id='guest',
                investigation_id='12345678-1234-5678-1234-567812345678')

        self.assertEqual(evidence['status'], 'UNAVAILABLE')
        self.assertIn('navigation timeout exceeded', evidence['error'])

    def test_historical_indicators_are_not_reexported_as_current_findings(self):
        from User.services.nikhil.threat_intel import ThreatIntelService

        trusted_domains = mock.MagicMock()
        trusted_domains.lookup_domain.return_value = {'is_known': False, 'verified': False}
        trusted_domains.extract_url_features.return_value = {}
        service = ThreatIntelService(trusted_domains=trusted_domains)
        sql_data = {
            'status': 'SUCCESS',
            'known_malicious_in_domain': 0,
            'historical_indicators': [{
                'type': 'THREAT_INTEL',
                'value': 'THREAT_INTEL:NETWORK:SSL_VERIFICATION_FAILED',
            }],
        }
        with mock.patch.object(service, '_check_local_sql', return_value=sql_data):
            evidence = service.analyze_threat_intel(
                'https://example.com/', external_lookups=False)

        self.assertEqual(evidence['sources']['local_sql']['historical_indicators'],
                         sql_data['historical_indicators'])
        self.assertEqual(evidence['external_indicators'], [])
        self.assertEqual(evidence['indicators'], [])


def _stub_orchestrator(webpage_delay=0.0, network_delay=0.0, visual_delay=0.0, ti_delay=0.0,
                       webpage_exc=None, ai_result=None, ti_probe=None):
    orch = FallbackOrchestrator()

    def webpage(url):
        time.sleep(webpage_delay)
        if webpage_exc:
            raise webpage_exc
        return {'status': 'SUCCESS', 'indicators': [], 'findings': [], 'text_content': ''}

    def network(url):
        time.sleep(network_delay)
        return {'status': 'SUCCESS', 'network_findings': [], 'domain': 'fixture.test',
                'ip_resolution': {'primary_ip': '192.0.2.10'}}

    def visual(url, scan_id=None, **kwargs):
        time.sleep(visual_delay)
        return {'status': 'UNAVAILABLE', 'visual_findings': []}

    def ti(url, domain=None, ip=None, scan_id=None, db_alias=None, external_lookups=True):
        if ti_probe is not None:
            ti_probe['db'] = get_current_db()
            ti_probe['db_alias'] = db_alias
            ti_probe['ip'] = ip
            ti_probe['external_lookups'] = external_lookups
        time.sleep(ti_delay)
        return {'status': 'SUCCESS', 'sources': {}, 'summary': {}}

    orch.webpage_analyzer = mock.Mock(analyze_webpage=webpage)
    orch.network_analyzer = mock.Mock(analyze_network=network)
    orch.visual_analyzer = mock.Mock(analyze_visual=visual)
    orch.threat_intel_service = mock.Mock(analyze_threat_intel=ti)
    orch.ai_analyzer = mock.Mock(analyze_with_ai=mock.Mock(
        return_value=ai_result or {'status': 'NOT_RUN', 'ai_required': False}))
    orch.mongo_repo = MongoDBRepository(collection=FakeCollection())
    return orch


class OrchestratorTests(SimpleTestCase):
    def setUp(self):
        MongoDBRepository._fallback_cache.clear()

    def test_every_collector_is_timed(self):
        evidence, _ = _stub_orchestrator().perform_deep_analysis(1, 'http://fixture.test/', tenant_id='guest')
        for name in ('webpage', 'network', 'visual', 'threat_intelligence', 'trusted_domain',
                     'prompt_injection', 'ai_analysis', 'forensic_store'):
            self.assertIn(name, evidence['collector_timings'])
            self.assertIn('seconds', evidence['collector_timings'][name])
        self.assertTrue(evidence['investigation']['complete'])
        self.assertEqual(evidence['forensic_storage']['status'], 'STORED')

    def test_independent_collectors_run_concurrently(self):
        orch = _stub_orchestrator(webpage_delay=1.0, network_delay=1.0, visual_delay=1.0)
        started = time.perf_counter()
        orch.perform_deep_analysis(2, 'http://fixture.test/', tenant_id='guest')
        self.assertLess(time.perf_counter() - started, 2.0)  # sequential would be >= 3 s

    def test_hanging_collector_times_out_and_other_evidence_is_preserved(self):
        orch = _stub_orchestrator(webpage_delay=5.0)
        with mock.patch.dict(FallbackOrchestrator.COLLECTOR_LIMITS, {'webpage': 0.5}):
            started = time.perf_counter()
            evidence, _ = orch.perform_deep_analysis(3, 'http://fixture.test/', tenant_id='guest')
        self.assertLess(time.perf_counter() - started, 2.5)
        self.assertEqual(evidence['webpage']['status'], 'TIMEOUT')
        self.assertEqual(evidence['collector_timings']['webpage']['status'], 'TIMEOUT')
        self.assertEqual(evidence['network']['status'], 'SUCCESS')
        self.assertEqual(evidence['threat_intelligence']['status'], 'SUCCESS')
        self.assertFalse(evidence['investigation']['complete'])
        # Reasons now also say why (collector message); the status prefix is unchanged.
        self.assertTrue(any(r.startswith('webpage: TIMEOUT') for r in evidence['investigation']['incomplete_reasons']),
                        evidence['investigation']['incomplete_reasons'])

    def test_collector_limit_counts_from_submission_not_from_wait(self):
        # network (awaited first) takes 1 s; webpage hangs with a 0.5 s limit. Webpage must
        # be stopped ~0.5 s after it started, not 0.5 s after network finished.
        orch = _stub_orchestrator(network_delay=1.0, webpage_delay=5.0)
        with mock.patch.dict(FallbackOrchestrator.COLLECTOR_LIMITS, {'webpage': 0.5}):
            evidence, _ = orch.perform_deep_analysis(9, 'http://fixture.test/', tenant_id='guest')
        timing = evidence['collector_timings']['webpage']
        self.assertEqual(timing['status'], 'TIMEOUT')
        # Already past its limit when network finished -> stopped immediately at ~1.0 s,
        # instead of waiting a further 0.5 s (old behaviour: ~1.5 s).
        self.assertLess(timing['seconds'], 1.3)

    def test_dns_timeout_marks_investigation_incomplete(self):
        bundle = evidence_bundle()
        bundle['network']['ip_resolution'] = {'error': 'DNS resolution timed out after 3s', 'timed_out': True}
        complete, reasons = FallbackOrchestrator.assess_completeness(bundle)
        self.assertFalse(complete)
        self.assertIn('network: DNS resolution timed out', reasons)
        # NXDOMAIN for the target is evidence about the site, not an incomplete investigation.
        bundle['network']['ip_resolution'] = {'error': 'DNS resolution failed: [Errno 11001]'}
        self.assertTrue(FallbackOrchestrator.assess_completeness(bundle)[0])

    def test_overall_budget_is_enforced(self):
        orch = _stub_orchestrator(webpage_delay=5.0, ti_delay=5.0)
        with override_settings(NIKHIL_MAX_SECONDS=1.5):
            started = time.perf_counter()
            evidence, _ = orch.perform_deep_analysis(4, 'http://fixture.test/', tenant_id='guest')
        self.assertLess(time.perf_counter() - started, 3.0)
        self.assertEqual(evidence['ai_analysis']['status'], 'NOT_RUN')
        self.assertTrue(evidence['ai_analysis'].get('skipped_for_budget'))
        self.assertFalse(evidence['investigation']['complete'])

    def test_collector_exception_is_contained(self):
        orch = _stub_orchestrator(webpage_exc=RuntimeError('boom'))
        evidence, _ = orch.perform_deep_analysis(5, 'http://fixture.test/', tenant_id='guest')
        self.assertEqual(evidence['webpage']['status'], 'ERROR')
        self.assertEqual(evidence['network']['status'], 'SUCCESS')

    def test_tenant_database_context_reaches_worker_threads(self):
        probe = {}
        token = set_current_db('user_7')
        try:
            _stub_orchestrator(ti_probe=probe).perform_deep_analysis(6, 'http://fixture.test/', tenant_id='user:7')
        finally:
            reset_current_db(token)
        self.assertEqual(probe['db'], 'user_7')
        self.assertEqual(probe['db_alias'], 'user_7')  # explicit tenant alias for SQL history
        self.assertEqual(probe['ip'], '192.0.2.10')  # TI receives the network collector's IP

    def test_tenant_identity_derived_from_request_alias(self):
        token = set_current_db('user_7')
        try:
            evidence, ref = _stub_orchestrator().perform_deep_analysis(10, 'http://fixture.test/')
        finally:
            reset_current_db(token)
        self.assertEqual(evidence['tenant_id'], 'user:7')

    def test_private_target_is_never_sent_to_external_providers(self):
        probe = {}
        orch = _stub_orchestrator(ti_probe=probe)
        orch.network_analyzer = mock.Mock(analyze_network=lambda url: {
            'status': 'BLOCKED', 'security_block': 'non_public_destination', 'network_findings': [],
            'ip_resolution': {}, 'domain': 'intranet.example'})
        evidence, _ = orch.perform_deep_analysis(11, 'http://intranet.example/', tenant_id='guest')
        self.assertFalse(probe['external_lookups'])
        orch.ai_analyzer.analyze_with_ai.assert_not_called()
        self.assertEqual(evidence['ai_analysis']['skipped_reason'], 'private_target')
        self.assertFalse(evidence['investigation']['complete'])

    def test_network_failure_on_internal_host_fails_closed(self):
        """Network TIMEOUT/ERROR on an internal-looking host: no TI provider or AI call."""
        for status in ('TIMEOUT', 'ERROR', 'FAILED'):
            for host_url in ('http://intranet.corp/admin', 'http://localhost:8080/', 'http://10.0.0.5/'):
                probe = {}
                orch = _stub_orchestrator(ti_probe=probe)
                orch.network_analyzer = mock.Mock(analyze_network=lambda url, st=status: {
                    'status': st, 'network_findings': [], 'ip_resolution': {}, 'domain': None})
                evidence, _ = orch.perform_deep_analysis(12, host_url, tenant_id='guest')
                self.assertFalse(probe['external_lookups'], (status, host_url))
                orch.ai_analyzer.analyze_with_ai.assert_not_called()
                self.assertFalse(evidence['investigation']['complete'])

    def test_network_failure_on_public_domain_still_consults_providers(self):
        probe = {}
        orch = _stub_orchestrator(ti_probe=probe)
        orch.network_analyzer = mock.Mock(analyze_network=lambda url: {
            'status': 'TIMEOUT', 'network_findings': [], 'ip_resolution': {}, 'domain': None})
        orch.perform_deep_analysis(13, 'https://login.example.com/', tenant_id='guest')
        self.assertTrue(probe['external_lookups'])

    def test_blocked_webpage_keeps_evidence_from_ai(self):
        orch = _stub_orchestrator()
        orch.webpage_analyzer = mock.Mock(analyze_webpage=lambda url: {
            'status': 'BLOCKED', 'security_block': 'non_public_destination', 'indicators': [], 'findings': []})
        evidence, _ = orch.perform_deep_analysis(14, 'https://redirector.example.com/', tenant_id='guest')
        orch.ai_analyzer.analyze_with_ai.assert_not_called()
        self.assertEqual(evidence['ai_analysis']['skipped_reason'], 'private_target')

    def test_threat_intel_service_skips_external_providers_for_private_target(self):
        from User.services.nikhil.threat_intel import ThreatIntelService
        svc = ThreatIntelService()
        for name in ('threatfox', 'urlhaus', 'abuseipdb'):
            setattr(svc, name, mock.Mock())
        with mock.patch.object(ThreatIntelService, '_check_local_sql', return_value={
                'status': 'SUCCESS', 'known_malicious_in_domain': 0, 'historical_indicators': []}):
            result = svc.analyze_threat_intel('http://10.0.0.5/admin', domain='10.0.0.5', ip='10.0.0.5',
                                              external_lookups=False)
        self.assertEqual(result['status'], 'SKIPPED_PRIVATE_TARGET')
        for name in ('threatfox', 'urlhaus', 'abuseipdb'):
            self.assertFalse(getattr(svc, name).method_calls, name)
        self.assertEqual(result['sources']['local_sql']['status'], 'SUCCESS')  # local history still runs

    def test_concurrent_visual_analyses_are_capped(self):
        from User.services.nikhil import orchestration_service as osvc
        active, peak, lock = [0], [0], threading.Lock()

        def visual(url, scan_id=None, **kwargs):
            with lock:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
            time.sleep(0.3)
            with lock:
                active[0] -= 1
            return {'status': 'UNAVAILABLE', 'visual_findings': []}

        orchs = []
        for _ in range(3):
            o = _stub_orchestrator()
            o.visual_analyzer = mock.Mock(analyze_visual=visual)
            orchs.append(o)
        threads = [threading.Thread(target=o.perform_deep_analysis, args=(20 + i, 'http://fixture.test/'),
                                    kwargs={'tenant_id': 'guest'}) for i, o in enumerate(orchs)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(peak[0], 1)  # VISUAL_MAX_CONCURRENT default

    def test_required_ai_failure_marks_investigation_incomplete(self):
        orch = _stub_orchestrator(ai_result={'status': 'UNAVAILABLE', 'ai_required': True})
        evidence, _ = orch.perform_deep_analysis(8, 'http://fixture.test/', tenant_id='guest')
        self.assertFalse(evidence['investigation']['complete'])


class IncompleteInvestigationGuardTests(SimpleTestCase):
    def _run(self, evidence, classification):
        svc = NikhilService()
        evidence = dict(evidence, scan_id=1, url='http://fixture.test/')
        complete, reasons = FallbackOrchestrator.assess_completeness(evidence)
        evidence['investigation'] = {'complete': complete, 'incomplete_reasons': reasons}
        evidence['forensic_storage'] = {'status': 'CACHE_ONLY', 'durable': False}
        svc.orchestrator = mock.Mock(perform_deep_analysis=mock.Mock(return_value=(evidence, 'local-cache-scan-1')),
                                     _mongo_repo=MongoDBRepository(collection=FakeCollection(
                                         fail_with=ServerSelectionTimeoutError('down'))))
        svc.classifier = mock.Mock(classify=mock.Mock(return_value={
            'final_classification': classification, 'risk_level': 'LOW', 'risk_score': 0.1,
            'evidence_summary': 'fixture', 'corroboration': {}, 'threat_indicators': []}))
        return svc.analyze_uncertain_url({'scan_id': 1, 'url': 'http://fixture.test/', 'tenant_id': 'guest',
                                          'initial_prediction': 'Benign', 'initial_confidence': 0.6})

    def test_benign_with_external_services_unavailable_becomes_needs_review(self):
        result = self._run(evidence_bundle(ti='UNAVAILABLE'), 'Benign')
        self.assertEqual(result['final_classification'], 'Unknown')
        self.assertFalse(result['investigation_complete'])
        self.assertIn('threat intelligence: UNAVAILABLE', result['evidence_summary'])

    def test_benign_with_timed_out_collector_becomes_needs_review(self):
        result = self._run(evidence_bundle(webpage='TIMEOUT'), 'Benign')
        self.assertEqual(result['final_classification'], 'Unknown')

    def test_complete_benign_is_kept(self):
        result = self._run(evidence_bundle(), 'Benign')
        self.assertEqual(result['final_classification'], 'Benign')
        self.assertTrue(result['investigation_complete'])

    def test_malicious_result_with_partial_evidence_is_kept(self):
        result = self._run(evidence_bundle(ti='UNAVAILABLE'), 'Phishing')
        self.assertEqual(result['final_classification'], 'Phishing')

    def test_forensic_failure_is_reported_separately_from_classification(self):
        result = self._run(evidence_bundle(), 'Benign')
        self.assertEqual(result['forensic_status'], 'CACHE_ONLY')
        self.assertIsNone(result['mongo_document_reference'])


class NetworkAnalyzerOverlapTests(SimpleTestCase):
    def test_reverse_dns_overlaps_head_and_tls_and_is_bounded(self):
        """PTR lookup runs alongside HEAD + TLS: total ~= max(steps), not their sum."""
        outbound.set_resolver(lambda host, port: ['93.184.216.34'])
        self.addCleanup(outbound.set_resolver, None)

        def slow_ptr(ip):
            time.sleep(5)  # longer than REVERSE_DNS_TIMEOUT
            return ('ptr.example', [], [ip])

        def slow_tls(url, evidence):
            time.sleep(0.8)

        def slow_head(*a, **k):
            time.sleep(0.8)
            raise outbound.OutboundError('timeout', 'fixture')

        with mock.patch('User.services.nikhil.network_analyzer.socket.gethostbyaddr', slow_ptr), \
                mock.patch.object(NetworkAnalyzer, 'REVERSE_DNS_TIMEOUT', 2.0), \
                mock.patch.object(outbound, 'safe_request', side_effect=slow_head), \
                mock.patch.object(NetworkAnalyzer, '_inspect_ssl_certificate', side_effect=slow_tls):
            started = time.perf_counter()
            evidence = NetworkAnalyzer.analyze_network('http://www.example.com/')
            elapsed = time.perf_counter() - started
        self.assertEqual(evidence['status'], 'SUCCESS')
        self.assertIsNone(evidence['ip_resolution']['reverse_dns'])
        # Sequential would be 2.0 (PTR limit) + 0.8 + 0.8 = 3.6 s; overlapped ~2.0 s.
        self.assertLess(elapsed, 2.6)
        self.assertGreaterEqual(elapsed, 1.9)
