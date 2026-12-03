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

from django.test import SimpleTestCase  # noqa: E402
from pymongo.errors import ConfigurationError, ServerSelectionTimeoutError  # noqa: E402

from User.db_manager import set_current_db, reset_current_db, get_current_db  # noqa: E402
from User.services.nikhil import mongodb_repository as mr  # noqa: E402
from User.services.nikhil.mongodb_repository import MongoDBRepository  # noqa: E402
from User.services.nikhil.network_analyzer import NetworkAnalyzer  # noqa: E402
from User.services.nikhil.webpage_analyzer import WebpageAnalyzer  # noqa: E402
from User.services.nikhil.orchestration_service import FallbackOrchestrator  # noqa: E402
from User.services.nikhil.nikhil_service import NikhilService  # noqa: E402

from .fixtures import LocalFixtureServer, FakeCollection, evidence_bundle  # noqa: E402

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
        self.assertEqual(ref, 'local-cache-scan-11')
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

    def test_tenant_derived_from_request_database_context(self):
        with mock.patch.object(mr.pymongo, 'MongoClient', side_effect=ConfigurationError('x')):
            repo = MongoDBRepository()
        token = set_current_db('user_42')
        try:
            repo.store_evidence({'scan_id': 9, 'owner': 'user42'})
            self.assertEqual(repo.get_evidence(9)['tenant_id'], 'user:42')
        finally:
            reset_current_db(token)
        self.assertIsNone(repo.get_evidence(9))  # guest cannot read user 42's evidence

    def test_invalid_tenant_rejected(self):
        repo = MongoDBRepository(collection=FakeCollection())
        with self.assertRaises(ValueError):
            repo.store_evidence({'scan_id': 1}, tenant_id='user:abc')


class NetworkAnalyzerTimeoutTests(SimpleTestCase):
    def test_dns_is_bounded_without_touching_global_socket_timeout(self):
        observed = []
        release = threading.Event()

        def hanging_lookup(host):
            observed.append(socket.getdefaulttimeout())
            release.wait(10)
            raise socket.gaierror('fixture')

        self.assertIsNone(socket.getdefaulttimeout())
        with mock.patch.object(NetworkAnalyzer, 'DNS_TIMEOUT', 0.5), \
                mock.patch('User.services.nikhil.network_analyzer.socket.gethostbyname_ex', hanging_lookup), \
                mock.patch('User.services.nikhil.network_analyzer.requests.head',
                           side_effect=__import__('requests').exceptions.ConnectionError('fixture')), \
                mock.patch.object(NetworkAnalyzer, '_inspect_ssl_certificate'):
            started = time.perf_counter()
            evidence = NetworkAnalyzer.analyze_network('http://fixture.invalid/')
            elapsed = time.perf_counter() - started
        release.set()
        self.assertLess(elapsed, 2.0)
        self.assertIn('timed out', evidence['ip_resolution']['error'])
        self.assertTrue(evidence['ip_resolution']['timed_out'])
        # The process-wide default socket timeout was never changed (it previously leaked
        # a 3 s timeout onto every socket created meanwhile, incl. dev-server connections).
        self.assertEqual(observed, [None])
        self.assertIsNone(socket.getdefaulttimeout())


class WebpageAnalyzerDeadlineTests(SimpleTestCase):
    def test_slow_drip_response_is_cut_off_by_total_deadline(self):
        with LocalFixtureServer() as server, mock.patch.object(WebpageAnalyzer, 'MAX_FETCH_SECONDS', 1.5):
            started = time.perf_counter()
            evidence = WebpageAnalyzer.analyze_webpage(server.base_url + '/drip')
            elapsed = time.perf_counter() - started
        self.assertEqual(evidence['status'], 'TIMEOUT')
        self.assertEqual(evidence['http_status'], 200)  # header evidence preserved
        self.assertLess(elapsed, 5.0)

    def test_normal_page_still_succeeds(self):
        with LocalFixtureServer() as server:
            evidence = WebpageAnalyzer.analyze_webpage(server.base_url + '/')
        self.assertEqual(evidence['status'], 'SUCCESS')

    def test_compressed_page_is_decoded(self):
        with LocalFixtureServer() as server:
            evidence = WebpageAnalyzer.analyze_webpage(server.base_url + '/gzip')
        self.assertEqual(evidence['status'], 'SUCCESS')
        self.assertIn('Compressed Welcome', str(evidence))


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

    def visual(url, scan_id=None):
        time.sleep(visual_delay)
        return {'status': 'UNAVAILABLE', 'visual_findings': []}

    def ti(url, domain=None, ip=None, scan_id=None):
        if ti_probe is not None:
            ti_probe['db'] = get_current_db()
            ti_probe['ip'] = ip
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
        self.assertIn('webpage: TIMEOUT', evidence['investigation']['incomplete_reasons'])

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
        with mock.patch.dict(os.environ, {'SECONDARY_ANALYSIS_MAX_SECONDS': '1.5'}):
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
        self.assertEqual(probe['ip'], '192.0.2.10')  # TI receives the network collector's IP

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
