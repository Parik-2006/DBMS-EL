"""
Tenant-scoped MongoDB repository for Secondary Deep Analysis forensic evidence.

Collection: ``deep_analysis_cases`` (``MONGODB_DATABASE`` / ``MONGODB_COLLECTION``).

Connection handling
-------------------
* One shared ``MongoClient`` per URI per process (thread-safe, pooled). Creating a
  ``MongoClient`` for a ``mongodb+srv://`` URI performs a blocking DNS SRV lookup,
  so constructing one per repository instance cost ~4 s *each* when DNS was broken.
* After a failure the URI is put on an exponential back-off (30 s -> 300 s). While
  backed off, ``MongoDBRepository()`` returns immediately with ``is_available() ==
  False`` -- a single investigation never retries a connection that just failed.
* Operation errors that indicate the server is unreachable also trigger back-off.
* TLS certificate verification is never disabled; ``certifi`` CA bundle is used
  when available.

Tenant isolation
----------------
Per-user MySQL databases each generate their own auto-increment ``scan_id`` so
``scan_id`` alone is NOT unique across users. Documents and the in-process cache
are keyed by ``(tenant_id, scan_id)``. ``tenant_id`` is derived server-side from
the request's database alias (``User.security.tenancy``), never from client input.

Durability
----------
``store_evidence`` returns a reference string and sets ``last_store_durable``.
When MongoDB is not configured or unreachable the document is kept only in a
bounded, tenant-keyed, per-process cache and the reference starts with
``local-cache:`` -- callers must report this as CACHE_ONLY, never as stored.
"""

import copy
import logging
import os
import threading
import time
from collections import OrderedDict

from User.security.redaction import redact_document, safe_exception_message
from User.security.tenancy import is_valid_tenant_id, tenant_id_for_alias

try:  # pragma: no cover - import guard for environments without pymongo
    import pymongo
    from pymongo.errors import (
        PyMongoError, ConnectionFailure, ServerSelectionTimeoutError,
        ConfigurationError, NetworkTimeout, AutoReconnect,
    )
    _UNREACHABLE_ERRORS = (ConnectionFailure, ServerSelectionTimeoutError, ConfigurationError,
                           NetworkTimeout, AutoReconnect)
except ImportError:  # pragma: no cover
    pymongo = None

    class PyMongoError(Exception):
        pass

    _UNREACHABLE_ERRORS = (PyMongoError,)

logger = logging.getLogger(__name__)

LOCAL_CACHE_PREFIX = 'local-cache:'
_LEGACY_CACHE_PREFIX = 'local-cache-scan-'

FORENSIC_STORED = 'STORED'
FORENSIC_CACHE_ONLY = 'CACHE_ONLY'
FORENSIC_NOT_CONFIGURED = 'NOT_CONFIGURED'


def _env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _client_kwargs():
    """Bounded timeouts. These bound each attempt; back-off bounds the number of attempts."""
    kwargs = {
        'serverSelectionTimeoutMS': _env_int('MONGODB_SERVER_SELECTION_TIMEOUT_MS', 4000),
        'connectTimeoutMS': _env_int('MONGODB_CONNECT_TIMEOUT_MS', 4000),
        'socketTimeoutMS': _env_int('MONGODB_SOCKET_TIMEOUT_MS', 5000),
        'retryWrites': True,
        'retryReads': True,
        'appname': 'MaliciousBot',
    }
    try:
        import certifi
        kwargs['tlsCAFile'] = certifi.where()
    except ImportError:
        pass
    return kwargs


class TenantScopedCache:
    """Bounded, thread-safe LRU cache keyed strictly by (tenant_id, scan_id)."""

    def __init__(self, max_entries=256):
        self.max_entries = max(1, int(max_entries))
        self._data = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def _key(tenant_id, scan_id):
        if not is_valid_tenant_id(tenant_id):
            raise ValueError('valid tenant_id required for evidence cache')
        return (tenant_id, int(scan_id))

    def put(self, tenant_id, scan_id, document):
        key = self._key(tenant_id, scan_id)
        with self._lock:
            self._data[key] = copy.deepcopy(document)
            self._data.move_to_end(key)
            while len(self._data) > self.max_entries:
                self._data.popitem(last=False)

    def get(self, tenant_id, scan_id):
        key = self._key(tenant_id, scan_id)
        with self._lock:
            doc = self._data.get(key)
            if doc is None:
                return None
            self._data.move_to_end(key)
            return copy.deepcopy(doc)

    def delete(self, tenant_id, scan_id):
        with self._lock:
            self._data.pop(self._key(tenant_id, scan_id), None)

    def clear(self):
        with self._lock:
            self._data.clear()

    def __len__(self):
        with self._lock:
            return len(self._data)


# ---------------------------------------------------------------------------
# Shared client registry with failure back-off
# ---------------------------------------------------------------------------
_client_lock = threading.Lock()
_clients = {}            # uri -> MongoClient
_client_failures = {}    # uri -> {'at': monotonic, 'count': int, 'error': str}
_BACKOFF_BASE_SECONDS = _env_int('MONGODB_FAILURE_BACKOFF_SECONDS', 30)
_BACKOFF_MAX_SECONDS = _env_int('MONGODB_FAILURE_BACKOFF_MAX_SECONDS', 300)


def _backoff_for(count):
    return min(_BACKOFF_MAX_SECONDS, _BACKOFF_BASE_SECONDS * (2 ** max(0, count - 1)))


def _record_failure_locked(uri, exc):
    prev = _client_failures.get(uri) or {'count': 0}
    _client_failures[uri] = {
        'at': time.monotonic(),
        'count': prev['count'] + 1,
        'error': type(exc).__name__,
    }


def _get_shared_client(uri):
    """Create (once) and reuse a MongoClient per URI; back off after failures.

    Returns None (immediately) while the URI is inside its back-off window.
    """
    if pymongo is None or not uri:
        return None
    with _client_lock:
        client = _clients.get(uri)
        if client is not None:
            return client
        failure = _client_failures.get(uri)
        if failure and time.monotonic() - failure['at'] < _backoff_for(failure['count']):
            return None
        started = time.perf_counter()
        try:
            # For mongodb+srv the SRV/TXT DNS lookup happens inside the constructor.
            client = pymongo.MongoClient(uri, **_client_kwargs())
            client.admin.command('ping')
        except Exception as exc:
            _record_failure_locked(uri, exc)
            elapsed = time.perf_counter() - started
            logger.warning(
                "MongoDB unavailable (%s after %.2fs); forensic evidence will be cache-only; "
                "next connection attempt in %ss",
                safe_exception_message(exc, limit=160), elapsed,
                _backoff_for(_client_failures[uri]['count']),
            )
            try:
                if client is not None:
                    client.close()
            except Exception:
                pass
            return None
        _clients[uri] = client
        _client_failures.pop(uri, None)
        logger.info("MongoDB connected in %.2fs", time.perf_counter() - started)
        return client


def _mark_unreachable(uri, exc):
    """An operation failed because the server is unreachable: drop client and back off."""
    with _client_lock:
        client = _clients.pop(uri, None)
        _record_failure_locked(uri, exc)
    if client is not None:
        try:
            client.close()
        except Exception:
            pass


def reset_shared_clients():
    """Close and forget shared clients and back-off state (tests / maintenance)."""
    with _client_lock:
        for client in _clients.values():
            try:
                client.close()
            except Exception:
                pass
        _clients.clear()
        _client_failures.clear()


def connection_status():
    """Non-sensitive MongoDB status for health/status endpoints and UI messages."""
    uri = os.environ.get('MONGODB_URI')
    if not uri:
        return {'configured': False, 'available': False}
    with _client_lock:
        if uri in _clients:
            return {'configured': True, 'available': True}
        failure = _client_failures.get(uri)
    if not failure:
        return {'configured': True, 'available': None}  # not attempted yet
    retry_in = max(0, int(_backoff_for(failure['count']) - (time.monotonic() - failure['at'])))
    return {'configured': True, 'available': False, 'last_error': failure['error'],
            'consecutive_failures': failure['count'], 'retry_in_seconds': retry_in}


def current_tenant_id():
    """Tenant of the current request context (guest when none)."""
    from User.db_manager import get_current_db
    try:
        return tenant_id_for_alias(get_current_db() or 'guest_db')
    except ValueError:
        return 'guest'


class MongoDBRepository:
    """Repository for tenant-scoped deep-analysis evidence. Cheap to construct."""

    _fallback_cache = TenantScopedCache(_env_int('MONGO_FALLBACK_CACHE_SIZE', 256))

    def __init__(self, collection=None):
        self.uri = os.environ.get('MONGODB_URI')
        self.db_name = os.environ.get('MONGODB_DATABASE', 'nikhil_db')
        self.collection_name = os.environ.get('MONGODB_COLLECTION', 'deep_analysis_cases')
        self.last_store_durable = False
        self.last_error = None
        self.client = None
        self.collection = collection
        if self.collection is None and self.uri:
            self.client = _get_shared_client(self.uri)
            if self.client is not None:
                self.collection = self.client[self.db_name][self.collection_name]

    def is_available(self):
        """Check if live MongoDB connection is available"""
        return self.collection is not None

    def is_configured(self):
        return bool(self.uri) or self.collection is not None

    @staticmethod
    def is_durable_reference(reference):
        ref = str(reference or '')
        return bool(ref) and not ref.startswith(LOCAL_CACHE_PREFIX) and not ref.startswith(_LEGACY_CACHE_PREFIX)

    def forensic_status(self):
        """Status of the most recent store_evidence call."""
        if self.last_store_durable:
            return FORENSIC_STORED
        return FORENSIC_CACHE_ONLY if self.is_configured() else FORENSIC_NOT_CONFIGURED

    @staticmethod
    def _resolve_identity(tenant_id, scan_id):
        tenant_id = tenant_id or current_tenant_id()
        if not is_valid_tenant_id(tenant_id):
            raise ValueError('A valid server-derived tenant_id is required for forensic evidence')
        try:
            return tenant_id, int(scan_id)
        except (TypeError, ValueError):
            raise ValueError('scan_id must be an integer')

    def _handle_operation_error(self, exc, action):
        self.last_error = type(exc).__name__
        if isinstance(exc, _UNREACHABLE_ERRORS) and self.uri and self.client is not None:
            _mark_unreachable(self.uri, exc)
            self.client = None
            self.collection = None
        logger.warning("MongoDB %s failed: %s", action, safe_exception_message(exc, limit=160))

    def store_evidence(self, evidence_data, tenant_id=None):
        """
        Upsert the deep analysis document keyed by (tenant_id, scan_id).

        Returns:
            str: Mongo document id when durable, else ``local-cache:...`` reference.
                 None if the document has no scan_id.
        """
        self.last_store_durable = False
        if not evidence_data.get("scan_id"):
            logger.error("Evidence document missing scan_id")
            return None
        tenant_id, scan_id = self._resolve_identity(tenant_id or evidence_data.get('tenant_id'),
                                                    evidence_data.get('scan_id'))
        document = redact_document(dict(evidence_data))
        document.pop('_id', None)
        document['tenant_id'] = tenant_id
        document['scan_id'] = scan_id

        # Always keep a tenant-keyed local copy for in-process retrieval
        self._fallback_cache.put(tenant_id, scan_id, document)
        cache_ref = f"{_LEGACY_CACHE_PREFIX}{scan_id}"

        if not self.is_available():
            logger.info("MongoDB unavailable: evidence for scan %s kept in process cache only", scan_id)
            return cache_ref

        try:
            result = self.collection.update_one(
                {"tenant_id": tenant_id, "scan_id": scan_id},
                {"$set": document},
                upsert=True,
            )
            if result.upserted_id is not None:
                ref = str(result.upserted_id)
            else:
                doc = self.collection.find_one({"tenant_id": tenant_id, "scan_id": scan_id}, {"_id": 1})
                ref = str(doc["_id"]) if doc else f"scan-{scan_id}"
            self.last_store_durable = True
            return ref
        except PyMongoError as e:
            self._handle_operation_error(e, 'store')
            return cache_ref

    def get_evidence(self, scan_id, tenant_id=None):
        """Retrieve the evidence document for (tenant, scan_id); None when not found."""
        tenant_id, scan_id = self._resolve_identity(tenant_id, scan_id)
        if self.is_available():
            try:
                doc = self.collection.find_one({"tenant_id": tenant_id, "scan_id": scan_id})
                if doc:
                    if "_id" in doc:
                        doc["_id"] = str(doc["_id"])
                    return doc
            except PyMongoError as e:
                self._handle_operation_error(e, 'read')
        return self._fallback_cache.get(tenant_id, scan_id)

    def delete_evidence(self, scan_id, tenant_id=None):
        """Delete evidence document (test cleanup only)."""
        tenant_id, scan_id = self._resolve_identity(tenant_id, scan_id)
        self._fallback_cache.delete(tenant_id, scan_id)
        if self.is_available():
            try:
                self.collection.delete_one({"tenant_id": tenant_id, "scan_id": scan_id})
                return True
            except PyMongoError as e:
                self._handle_operation_error(e, 'delete')
                return False
        return True
