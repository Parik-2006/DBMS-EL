"""
Isolated settings for the regression suite.

* SQLite instead of MySQL: tests never touch the local/production MySQL server.
* No MongoDB URI, AI providers or external threat intelligence: tests use
  controlled fixtures/mocks and never contact external services or real websites.

Run:
    python manage.py test regression_tests --settings=MaliciousBot.settings_test
"""
import os
import tempfile

# Must be set before the base settings load .env (it only uses setdefault).
for _name in ('MONGODB_URI', 'GEMINI_API_KEY', 'OPENROUTER_API_KEY', 'THREATFOX_API_KEY',
              'URLHAUS_API_KEY', 'ABUSEIPDB_API_KEY'):
    os.environ[_name] = ''
for _name in ('AI_ENABLED', 'GEMINI_ENABLED', 'OPENROUTER_ENABLED', 'THREAT_INTEL_ENABLED'):
    os.environ[_name] = 'false'

from .settings import *  # noqa: E402,F401,F403

_TEST_DIR = os.environ.get('MALICIOUSBOT_TEST_DIR') or tempfile.mkdtemp(prefix='maliciousbot_test_')

DATABASES = {
    'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': os.path.join(_TEST_DIR, 'core.sqlite3'),
                'TEST': {'NAME': os.path.join(_TEST_DIR, 'test_core.sqlite3')}},
    'guest_db': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': os.path.join(_TEST_DIR, 'guest.sqlite3'),
                 'TEST': {'NAME': os.path.join(_TEST_DIR, 'test_guest.sqlite3')}},
}
CACHES = {'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}}
MEDIA_ROOT = os.path.join(_TEST_DIR, 'media')
PASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']
