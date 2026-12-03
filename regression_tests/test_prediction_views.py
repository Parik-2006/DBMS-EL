"""End-to-end prediction view tests with controlled fixtures (no external network)."""
import logging
import os
import threading
import time
import unittest
from unittest import mock

from django.conf import settings

from User.tests.helpers import ISOLATED, TenantTestCase, _route_db, fake_resolver

if not ISOLATED:
    raise unittest.SkipTest('Run with --settings=MaliciousBot.settings_test (isolated SQLite tenants).')

from django.contrib.auth.models import User as AuthUser  # noqa: E402
from django.core.cache import cache  # noqa: E402
from django.test import LiveServerTestCase, override_settings  # noqa: E402
from pymongo.errors import ConfigurationError  # noqa: E402

from User.models import Scan, ScanFallbackResult, ScanFinalDecision, MaliciousBot  # noqa: E402
from User.services.ml_service import MLPredictionService  # noqa: E402
from User.services.nikhil import mongodb_repository as mr  # noqa: E402
from User.services.nikhil.webpage_analyzer import WebpageAnalyzer  # noqa: E402
from User.services.nikhil.network_analyzer import NetworkAnalyzer  # noqa: E402
from User.services.nikhil.visual_analyzer import VisualAnalyzer  # noqa: E402
from User.services.nikhil.threat_intel import ThreatIntelService  # noqa: E402
from User.services.nikhil.ai_analyzer import AIAnalyzer  # noqa: E402
from User.services.nikhil.orchestration_service import FallbackOrchestrator  # noqa: E402

FIXTURE_URL = 'http://fixture-site.test/account/verify'
TOKEN = 'a' * 32


def _prediction(confident):
    def fake_make_prediction(pipeline, url, scan_obj, db=None):
        conf = 0.93 if confident else 0.55
        return {'scan_id': scan_obj.id, 'url': url, 'predicted_class': 'Phishing', 'confidence': conf,
                'risk_score': conf, 'scan_status': 'CONFIDENT' if confident else 'UNCERTAIN',
                'model_name': 'RandomForest', 'probabilities': {}, 'is_confident': confident,
                'fallback_needed': not confident,
                'pari_features': MLPredictionService.extract_pari_features(url)}
    return fake_make_prediction


def _collectors(webpage=None, ti_status='SUCCESS', webpage_delay=0.0):
    """Patch every Secondary Deep Analysis collector with a local fixture."""
    def webpage_fn(url):
        time.sleep(webpage_delay)
        return webpage or {'status': 'SUCCESS', 'indicators': [], 'findings': [], 'http_status': 200}
    return [
        mock.patch.object(WebpageAnalyzer, 'analyze_webpage', side_effect=webpage_fn),
        mock.patch.object(NetworkAnalyzer, 'analyze_network', return_value={
            'status': 'SUCCESS', 'network_findings': [], 'domain': 'fixture-site.test',
            'ip_resolution': {'primary_ip': '192.0.2.10'},
            'ssl': {'is_https': False}, 'http_metadata': {}, 'dns': {}}),
        mock.patch.object(VisualAnalyzer, 'analyze_visual', return_value={
            'status': 'UNAVAILABLE', 'visual_findings': [], 'error': 'fixture'}),
        mock.patch.object(ThreatIntelService, 'analyze_threat_intel', return_value={
            'status': ti_status, 'sources': {}, 'summary': {'positive_hits': 0}, 'external_indicators': []}),
        mock.patch.object(AIAnalyzer, 'analyze_with_ai', return_value={
            'status': 'NOT_RUN', 'ai_required': False, 'ai_called': False}),
    ]


class PredictionViewTests(TenantTestCase):
    """alice -> user_1, bob -> user_2 (separate SQLite tenant databases)."""

    def setUp(self):
        super().setUp()
        mr.reset_shared_clients()
        self.addCleanup(mr.reset_shared_clients)
        self.user = self.alice
        self.client.force_login(self.user)

    def _start(self, patches):
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _post(self, url=FIXTURE_URL, token=TOKEN):
        return self.client.post('/predict', {'url': url, 'submission_token': token})

    def test_get_renders_form_with_token_and_submit_guard(self):
        response = self.client.get('/predict')
        html = response.content.decode()
        self.assertEqual(response.status_code, 200)
        self.assertRegex(html, r'name="submission_token" value="[0-9a-f]{32}"')
        self.assertIn('id="analysis-progress"', html)
        self.assertIn("form.dataset.submitting === '1'", html)

    def test_confident_prediction(self):
        self._start([mock.patch.object(MLPredictionService, 'make_prediction', side_effect=_prediction(True))])
        response = self._post()
        html = response.content.decode()
        self.assertContains(response, 'PRIMARY ANALYSIS')
        self.assertIn('Phishing', html)
        self.assertEqual(Scan.objects.using('user_1').count(), 1)
        self.assertEqual(MaliciousBot.objects.using('user_1').count(), 1)
        self.assertNotIn('Nikhil', html)

    def test_uncertain_prediction_with_mongodb_unavailable(self):
        self._start(_collectors() + [
            mock.patch.object(MLPredictionService, 'make_prediction', side_effect=_prediction(False)),
            mock.patch.dict(os.environ, {'MONGODB_URI': 'mongodb+srv://u:p@cluster0.fixture.invalid/db'}),
        ])
        with mock.patch.object(mr.pymongo, 'MongoClient',
                               side_effect=ConfigurationError('DNS timed out')) as client_cls:
            response = self._post()
            history = self.client.get('/data')
        html = response.content.decode()
        self.assertEqual(client_cls.call_count, 1)  # one attempt for the whole investigation (+ History)
        # Evidence is now queued durably in the tenant database (survives restarts);
        # still never reported as STORED.
        self.assertEqual(Scan.objects.using('user_1').get().forensic_status, 'QUEUED')
        from User.models import ForensicOutbox
        self.assertEqual(ForensicOutbox.objects.using('user_1').get().status, 'PENDING')
        self.assertEqual(history.status_code, 200)
        self.assertIn('SECONDARY DEEP ANALYSIS', html)
        self.assertIn('could not be stored in MongoDB', html)
        self.assertIn('NOT STORED', html)
        self.assertNotIn('Nikhil', html)
        scan = Scan.objects.using('user_1').get()
        self.assertEqual(scan.status, 'COMPLETED')
        fallback = ScanFallbackResult.objects.using('user_1').get(scan=scan)
        self.assertIsNone(fallback.mongo_document_reference)  # never a fake reference
        self.assertTrue(ScanFinalDecision.objects.using('user_1').filter(scan=scan).exists())

    def test_failed_outbox_enqueue_is_never_reported_as_queued(self):
        """If the durable outbox cannot be written (e.g. a tenant DB before migration
        0015), the evidence is only in memory: CACHE_ONLY, never QUEUED or STORED."""
        from User.services.nikhil import forensic_outbox
        self._start(_collectors() + [
            mock.patch.object(MLPredictionService, 'make_prediction', side_effect=_prediction(False)),
            mock.patch.dict(os.environ, {'MONGODB_URI': 'mongodb+srv://u:p@cluster0.fixture.invalid/db'}),
            mock.patch.object(forensic_outbox, 'enqueue', return_value=False),
        ])
        with mock.patch.object(mr.pymongo, 'MongoClient', side_effect=ConfigurationError('DNS timed out')):
            response = self._post()
        html = response.content.decode()
        self.assertEqual(Scan.objects.using('user_1').get().forensic_status, 'CACHE_ONLY')
        self.assertNotIn('QUEUED', html)
        self.assertIn('NOT STORED', html)

    def test_uncertain_timeout_does_not_return_benign(self):
        benign_page = {'status': 'SUCCESS', 'indicators': [], 'findings': [], 'http_status': 200}
        self._start(_collectors(webpage=benign_page, ti_status='UNAVAILABLE', webpage_delay=3.0) + [
            mock.patch.object(MLPredictionService, 'make_prediction', side_effect=_prediction(False)),
            mock.patch.dict(FallbackOrchestrator.COLLECTOR_LIMITS, {'webpage': 0.5}),
        ])
        started = time.perf_counter()
        response = self._post()
        self.assertLess(time.perf_counter() - started, 3.0)
        html = response.content.decode()
        self.assertIn('INCOMPLETE', html)
        self.assertIn('Secondary Deep Analysis was incomplete', html)
        decision = ScanFinalDecision.objects.using('user_1').get()
        self.assertNotEqual(decision.final_classification, 'Benign')

    def test_duplicate_submission_creates_one_scan(self):
        self._start(_collectors() + [
            mock.patch.object(MLPredictionService, 'make_prediction', side_effect=_prediction(False))])
        first = self._post()
        second = self._post()
        self.assertEqual(Scan.objects.using('user_1').count(), 1)
        self.assertEqual(MaliciousBot.objects.using('user_1').count(), 1)
        self.assertContains(second, 'submitted more than once')
        self.assertContains(first, 'SECONDARY DEEP ANALYSIS')
        self.assertNotContains(first, 'submitted more than once')

    def test_in_flight_duplicate_waits_for_original_result(self):
        claim = f"predict:claim:{self.user.id}:{TOKEN}"
        result = f"predict:result:{self.user.id}:{TOKEN}"
        cache.add(claim, '1', 60)  # original request still running
        timer = threading.Timer(0.6, lambda: cache.set(result, {'status': 200, 'context': {
            'url': FIXTURE_URL, 'prediction': 'URL classified as: Phishing', 'prediction_type': 'Phishing',
            'is_confident': True, 'confidence': '93.00%', 'notices': []}}, 60))
        timer.start()
        self.addCleanup(timer.cancel)
        with mock.patch('User.views._run_prediction') as run:
            response = self._post()
        run.assert_not_called()
        self.assertEqual(Scan.objects.using('user_1').count(), 0)
        self.assertContains(response, '<span class="confidence-value">93.00%</span>', html=False)
        self.assertContains(response, 'submitted more than once')

    def test_new_token_is_a_new_submission(self):
        self._start([mock.patch.object(MLPredictionService, 'make_prediction', side_effect=_prediction(True))])
        self._post(token='b' * 32)
        self._post(token='c' * 32)
        self.assertEqual(Scan.objects.using('user_1').count(), 2)

    def test_tokens_are_scoped_per_user(self):
        self._start([mock.patch.object(MLPredictionService, 'make_prediction', side_effect=_prediction(True))])
        self._post()
        self.client.force_login(self.bob)
        response = self._post()  # same token value, different user: not treated as a duplicate
        self.assertNotContains(response, 'submitted more than once')
        self.assertEqual(Scan.objects.using('user_1').count(), 1)
        self.assertEqual(Scan.objects.using('user_2').count(), 1)  # each tenant in its own database

    def test_prediction_logs_contain_no_user_or_url(self):
        self._start(_collectors() + [
            mock.patch.object(MLPredictionService, 'make_prediction', side_effect=_prediction(False))])
        with self.assertLogs('User', level='DEBUG') as logs:
            self._post()
        output = '\n'.join(logs.output)
        self.assertIn('Secondary Deep Analysis', output)
        for secret in ('alice', 'alice@example.test', FIXTURE_URL, 'fixture-site.test/account'):
            self.assertNotIn(secret, output)

    def test_ml_engine_unavailable_is_reported_truthfully_and_replayed(self):
        with mock.patch('User.views.ML_AVAILABLE', False):
            first = self._post()
            second = self._post()
        self.assertEqual(first.status_code, 503)
        self.assertEqual(second.status_code, 503)  # replay keeps the original status
        self.assertNotContains(first, 'appears safe', status_code=503)
        self.assertFalse(Scan.objects.using('user_1').exists())

    @mock.patch.dict(os.environ, {'RATE_LIMIT_SCAN': '1/600'})
    def test_rate_limited_attempt_releases_its_token(self):
        self._start([mock.patch.object(MLPredictionService, 'make_prediction', side_effect=_prediction(True))])
        self._post(token='d' * 32)
        limited = self._post(token='e' * 32)
        self.assertEqual(limited.status_code, 429)
        self.assertIsNone(cache.get(f"predict:claim:{self.user.id}:{'e' * 32}"))
        self.assertEqual(Scan.objects.using('user_1').count(), 1)

    def test_intentional_rescan_creates_a_new_scan(self):
        self._start([mock.patch.object(MLPredictionService, 'make_prediction', side_effect=_prediction(True))])
        self.client.get('/predict')
        self._post(token='f' * 32)
        self._post(token='0' * 32)  # the user re-submitted the same URL from a fresh form
        self.assertEqual(Scan.objects.using('user_1').count(), 2)
        self.assertEqual(MaliciousBot.objects.using('user_1').count(), 2)


@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.db.DatabaseCache',
                                       'LOCATION': 'maliciousbot_cache'}})
class CrossWorkerIdempotencyTests(TenantTestCase):
    """CACHE_BACKEND=database (render.yaml): the claim is a row in the shared cache
    table, so separate gunicorn worker processes see the same claim."""

    def setUp(self):
        from django.core.management import call_command
        call_command('createcachetable', database='default', verbosity=0)
        super().setUp()
        self.client.force_login(self.alice)

    def test_database_cache_add_is_atomic_across_independent_cache_instances(self):
        from django.core.cache.backends.db import DatabaseCache
        params = {}
        workers = [DatabaseCache('maliciousbot_cache', params) for _ in range(2)]  # two "processes"
        key = 'predict:claim:1:' + '9' * 32
        self.assertTrue(workers[0].add(key, '1', 60))
        self.assertFalse(workers[1].add(key, '1', 60))

    def test_duplicate_post_with_shared_database_cache_creates_one_scan(self):
        with mock.patch.object(MLPredictionService, 'make_prediction', side_effect=_prediction(True)):
            self.client.post('/predict', {'url': FIXTURE_URL, 'submission_token': TOKEN})
            second = self.client.post('/predict', {'url': FIXTURE_URL, 'submission_token': TOKEN})
        self.assertContains(second, 'submitted more than once')
        self.assertEqual(Scan.objects.using('user_1').count(), 1)


class RegistrationLoggingAndFaviconTests(TenantTestCase):

    def test_registration_and_login_logs_contain_no_username_or_email(self):
        with mock.patch('User.db_manager.ensure_user_database', return_value='guest_db'), \
                self.assertLogs('User', level='DEBUG') as logs:
            self.client.post('/register', {'username': 'private_name', 'email': 'private@example.test',
                                           'password': 'Fixture-Pass-789!', 'password2': 'Fixture-Pass-789!'})
            self.client.post('/login', {'username': 'private_name', 'password': 'wrong-password'})
        output = '\n'.join(logs.output)
        self.assertIn('[REGISTER] account created and workspace provisioned (user id', output)
        self.assertNotIn('private_name', output)
        self.assertNotIn('private@example.test', output)
        self.assertTrue(AuthUser.objects.filter(username='private_name').exists())

    def test_favicon(self):
        response = self.client.get('/favicon.ico')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response['Location'], '/static/images/logo.png')
        static = self.client.get(response['Location'])
        self.assertEqual(static.status_code, 200)
        self.assertIn('rel="icon"', self.client.get('/login').content.decode())


class ConcurrentDuplicateSubmissionTests(LiveServerTestCase):
    """Two simultaneous POSTs of one form over real sockets -> exactly one Scan."""
    databases = '__all__'

    def setUp(self):
        from User.security import outbound
        cache.clear()
        outbound.set_resolver(fake_resolver)
        self.addCleanup(outbound.set_resolver, None)
        for p in [mock.patch('User.middleware.ensure_user_database', side_effect=_route_db),
                  mock.patch.object(MLPredictionService, 'make_prediction', side_effect=_prediction(False))] \
                + _collectors(webpage_delay=1.5):
            p.start()
            self.addCleanup(p.stop)
        self.user = AuthUser.objects.create_user('live_user', 'live@example.test', 'pw-fixture-999')
        self.alias = f"user_{self.user.id}"

    def test_simultaneous_duplicate_posts(self):
        import re
        import requests
        session = requests.Session()
        login = session.get(f"{self.live_server_url}/login")
        csrf = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', login.text).group(1)
        session.post(f"{self.live_server_url}/login",
                     data={'username': 'live_user', 'password': 'pw-fixture-999', 'csrfmiddlewaretoken': csrf},
                     headers={'Referer': f"{self.live_server_url}/login"})
        form = session.get(f"{self.live_server_url}/predict").text
        csrf = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', form).group(1)
        token = re.search(r'name="submission_token" value="([0-9a-f]{32})"', form).group(1)
        payload = {'url': FIXTURE_URL, 'submission_token': token, 'csrfmiddlewaretoken': csrf}
        responses = [None, None]

        def submit(i):
            responses[i] = session.post(f"{self.live_server_url}/predict", data=payload, timeout=60,
                                        headers={'Referer': f"{self.live_server_url}/predict"})

        threads = [threading.Thread(target=submit, args=(i,)) for i in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(90)
        self.assertTrue(all(r is not None and r.status_code == 200 for r in responses))
        self.assertEqual(Scan.objects.using(self.alias).count(), 1)
        self.assertEqual(MaliciousBot.objects.using(self.alias).count(), 1)
        self.assertEqual(sum('submitted more than once' in r.text for r in responses), 1)
        self.assertTrue(all('SECONDARY DEEP ANALYSIS' in r.text for r in responses))
