"""Deployment configuration consistency (render.yaml, build.sh, settings). No network."""
import os
import re
import unittest

from django.conf import settings
from django.test import SimpleTestCase

ROOT = settings.BASE_DIR


def _read(name):
    with open(os.path.join(ROOT, name), encoding='utf-8') as fh:
        return fh.read()


def _env_value(render_yaml, key):
    m = re.search(rf'- key: {key}\s*\n\s*value: "?([^"\n]+)"?', render_yaml)
    return m.group(1) if m else None


class RenderDeploymentConfigTests(SimpleTestCase):
    def setUp(self):
        self.render = _read('render.yaml')
        self.build = _read('build.sh')

    def test_gunicorn_timeout_exceeds_analysis_budget_and_duplicate_wait(self):
        start = re.search(r'startCommand:\s*"([^"]+)"', self.render).group(1)
        timeout = int(re.search(r'--timeout\s+(\d+)', start).group(1))
        budget = float(_env_value(self.render, 'NIKHIL_MAX_SECONDS'))
        # A duplicate POST waits up to budget + 30 s for the original (views._await_original_submission).
        self.assertGreater(timeout, budget + 30)
        self.assertRegex(start, r'--workers\s+\d+')
        self.assertRegex(start, r'--threads\s+\d+')

    def test_shared_cache_for_cross_worker_idempotency_and_rate_limits(self):
        self.assertEqual(_env_value(self.render, 'CACHE_BACKEND'), 'database')
        self.assertIn('createcachetable', self.build)

    def test_no_automatic_deploy_and_migration_gate(self):
        self.assertRegex(self.render, r'autoDeploy:\s*false')
        self.assertEqual(_env_value(self.render, 'ALLOW_BUILD_MIGRATIONS'), 'false')
        gate = self.build.index('ALLOW_BUILD_MIGRATIONS')
        first_migrate = self.build.index('python manage.py migrate --noinput\n')
        self.assertLess(gate, first_migrate)  # the gate runs before any schema change
        self.assertIn('migrate --check', self.build)
        self.assertIn('exit 1', self.build[gate:first_migrate])

    def test_no_secrets_declared_in_render_yaml(self):
        for key in ('MONGODB_URI', 'MYSQL_PASSWORD', 'GEMINI_API_KEY', 'ABUSEIPDB_API_KEY'):
            self.assertIsNone(_env_value(self.render, key), key)
        self.assertNotRegex(self.render, r'mongodb(\+srv)?://')

    def test_visual_and_pool_bounds_declared(self):
        self.assertEqual(_env_value(self.render, 'VISUAL_MAX_CONCURRENT'), '1')
        self.assertTrue(_env_value(self.render, 'SECONDARY_ANALYSIS_WORKERS').isdigit())

    def test_test_settings_never_use_real_credentials(self):
        if not settings.SETTINGS_MODULE.endswith('settings_test'):
            raise unittest.SkipTest('only meaningful under settings_test')
        for name in ('MONGODB_URI', 'GEMINI_API_KEY', 'OPENROUTER_API_KEY', 'THREATFOX_API_KEY',
                     'URLHAUS_API_KEY', 'ABUSEIPDB_API_KEY'):
            self.assertFalse(os.environ.get(name), name)
        for alias, cfg in settings.DATABASES.items():
            self.assertTrue(cfg['ENGINE'].endswith('sqlite3'), alias)


class PrimaryAnalysisDatasetPathTests(SimpleTestCase):
    def test_model_trains_when_process_runs_from_another_directory(self):
        """The 400-URL dataset is located from the project, not from the current directory."""
        import tempfile
        from User import views
        self.assertTrue(os.path.isabs(views.DATASET_PATH))
        self.assertTrue(os.path.exists(views.DATASET_PATH))
        saved = (views.pipeline, views.model_trained)
        cwd = os.getcwd()
        try:
            views.pipeline, views.model_trained = None, False
            with tempfile.TemporaryDirectory() as elsewhere:
                os.chdir(elsewhere)
                try:
                    self.assertTrue(views.train_model())
                finally:
                    os.chdir(cwd)
            self.assertIsNotNone(views.pipeline)
            self.assertEqual(len(views.pipeline.classes_) if hasattr(views.pipeline, 'classes_')
                             else len(views.pipeline[-1].classes_), 4)
        finally:
            views.pipeline, views.model_trained = saved
