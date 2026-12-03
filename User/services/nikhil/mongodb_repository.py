"""
Tenant-isolated MongoDB repository for Nikhil forensic evidence.

Collection: ``deep_analysis_cases`` (``MONGODB_DATABASE`` / ``MONGODB_COLLECTION``).

Identity (Phase 1)
------------------
Per-user MySQL databases each generate their own auto-increment ``scan_id``, so
``scan_id`` alone is NOT unique across users. Every document is therefore keyed
by the compound identity ``(tenant_id, scan_id)`` and also carries the globally
unique ``investigation_id`` (``Scan.investigation_id``). ``tenant_id`` is always
derived server-side (``User.security.tenancy``), never from client input.

Legacy documents (written before Phase 1) have no ``tenant_id``. They are never
returned by normal retrieval (tenant filter excludes them) and are only
re-assigned by the explicit, verifiable backfill in
``manage.py mongo_tenant_maintenance``. Nothing here deletes legacy evidence.

Durability
----------
``store_evidence`` returns a reference string and sets ``last_store_durable``.
When MongoDB is not configured/unreachable the document is kept only in a
bounded, tenant-keyed, per-process cache and the reference starts with
``local-cache:`` -- callers must record this as CACHE_ONLY, never as stored.

Connection handling
-------------------
One shared ``MongoClient`` per URI per process. For ``mongodb+srv://`` URIs the
constructor performs a blocking DNS SRV lookup, so after a failure the URI is
put on exponential back-off (30 s doubling to 300 s): repository construction
then returns immediately and one investigation never retries a connection that
just failed. Operation errors meaning "server unreachable" also trigger
back-off. Timeouts are bounded; TLS certificate verification is never disabled.
"""

import copy
import logging
import os
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone

from User.security.redaction import redact_document, safe_exception_message
from User.security.tenancy import is_valid_tenant_id

try:  # pragma: no cover - import guard for environments without pymongo
    import pymongo
    from pymongo.errors import (
        PyMongoError, ConnectionFailure, ServerSelectionTimeoutError, ConfigurationError,
        NetworkTimeout, AutoReconnect,
    )
    _UNREACHABLE_ERRORS = (ConnectionFailure, ServerSelectionTimeoutError, ConfigurationError,
                           NetworkTimeout, AutoReconnect)
except ImportError:  # pragma: no cover
    pymongo = None

    class PyMongoError(Exception):
        pass

    _UNREACHABLE_ERRORS = (PyMongoError,)

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 2
LOCAL_CACHE_PREFIX = 'local-cache:'

FORENSIC_STORED = 'STORED'
FORENSIC_CACHE_ONLY = 'CACHE_ONLY'
FORENSIC_NOT_CONFIGURED = 'NOT_CONFIGURED'


def _env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _client_kwargs():
    """Bounded per-attempt timeouts (back-off bounds the number of attempts)."""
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

INDEX_SPECS = (
    {
        'keys': [('tenant_id', 1), ('scan_id', 1)],
        'name': 'uq_tenant_scan',
        'unique': True,
        'partialFilterExpression': {'tenant_id': {'$exists': True}},
    },
    {
        'keys': [('investigation_id', 1)],
        'name': 'uq_investigation_id',
        'unique': True,
        'partialFilterExpression': {'investigation_id': {'$exists': True}},
    },
)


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


_client_lock = threading.Lock()
_clients = {}            # uri -> MongoClient
_client_failures = {}    # uri -> {'at': monotonic, 'count': int, 'error': str}
_BACKOFF_BASE_SECONDS = _env_int('MONGODB_FAILURE_BACKOFF_SECONDS', 30)
_BACKOFF_MAX_SECONDS = _env_int('MONGODB_FAILURE_BACKOFF_MAX_SECONDS', 300)


def _backoff_for(count):
    return min(_BACKOFF_MAX_SECONDS, _BACKOFF_BASE_SECONDS * (2 ** max(0, count - 1)))


def _record_failure_locked(uri, exc):
    prev = _client_failures.get(uri) or {'count': 0}
    _client_failures[uri] = {'at': time.monotonic(), 'count': prev['count'] + 1, 'error': type(exc).__name__}


def _get_shared_client(uri):
    """Create (once) and reuse a MongoClient per URI; back off after failures.

    Returns None immediately while the URI is inside its back-off window.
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
        client = None
        try:
            client = pymongo.MongoClient(uri, **_client_kwargs())  # SRV lookup happens here
            client.admin.command('ping')  # once per process, not per repository use
        except Exception as exc:
            _record_failure_locked(uri, exc)
            logger.warning("MongoDB unavailable (%s after %.2fs); forensic evidence will be cache-only; "
                           "next connection attempt in %ss", safe_exception_message(exc, limit=160),
                           time.perf_counter() - started, _backoff_for(_client_failures[uri]['count']))
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass
            return None
        _clients[uri] = client
        _client_failures.pop(uri, None)
        logger.info("MongoDB connected in %.2fs", time.perf_counter() - started)
        return client


def _mark_unreachable(uri, exc):
    """An operation failed because the server is unreachable: drop the client and back off."""
    with _client_lock:
        client = _clients.pop(uri, None)
        _record_failure_locked(uri, exc)
    if client is not None:
        try:
            client.close()
        except Exception:
            pass


def connection_status():
    """Non-sensitive MongoDB status for health/status endpoints and the UI."""
    uri = os.environ.get('MONGODB_URI')
    if not uri:
        return {'configured': False, 'available': False}
    with _client_lock:
        if uri in _clients:
            return {'configured': True, 'available': True}
        failure = _client_failures.get(uri)
    if not failure:
        return {'configured': True, 'available': None}  # not attempted yet in this process
    retry_in = max(0, int(_backoff_for(failure['count']) - (time.monotonic() - failure['at'])))
    return {'configured': True, 'available': False, 'last_error': failure['error'],
            'consecutive_failures': failure['count'], 'retry_in_seconds': retry_in}


def reset_shared_clients():
    """Close and forget shared clients (tests / maintenance)."""
    with _client_lock:
        for client in _clients.values():
            try:
                client.close()
            except Exception:
                pass
        _clients.clear()
        _client_failures.clear()


class MongoDBRepository:
    """Repository for tenant-scoped deep-analysis evidence."""

    _fallback_cache = TenantScopedCache(int(os.environ.get('MONGO_FALLBACK_CACHE_SIZE', '256')))

    def __init__(self, collection=None):
        self.uri = os.environ.get('MONGODB_URI')
        self.db_name = os.environ.get('MONGODB_DATABASE', 'nikhil_db')
        self.collection_name = os.environ.get('MONGODB_COLLECTION', 'deep_analysis_cases')
        self.last_store_durable = False
        self.last_document = None
        self.last_error = None
        self.client = None
        self.collection = collection
        if self.collection is None and self.uri:
            self.client = _get_shared_client(self.uri)
            if self.client is not None:
                self.collection = self.client[self.db_name][self.collection_name]

    def is_available(self):
        return self.collection is not None

    def is_configured(self):
        return bool(self.uri) or self.collection is not None

    def forensic_status(self):
        """Outcome of the most recent store_evidence call."""
        if self.last_store_durable:
            return FORENSIC_STORED
        return FORENSIC_CACHE_ONLY if self.is_configured() else FORENSIC_NOT_CONFIGURED

    def _handle_operation_error(self, exc, action, scan_id):
        self.last_error = type(exc).__name__
        if isinstance(exc, _UNREACHABLE_ERRORS) and self.uri and self.client is not None:
            _mark_unreachable(self.uri, exc)
            self.client = None
            self.collection = None
        logger.warning("MongoDB evidence %s failed for scan %s: %s", action, scan_id, type(exc).__name__)

    @staticmethod
    def _require_identity(tenant_id, scan_id):
        if not is_valid_tenant_id(tenant_id):
            raise ValueError('A valid server-derived tenant_id is required for forensic evidence')
        try:
            return int(scan_id)
        except (TypeError, ValueError):
            raise ValueError('scan_id must be an integer')

    @staticmethod
    def is_durable_reference(reference):
        return bool(reference) and not str(reference).startswith(LOCAL_CACHE_PREFIX) \
            and not str(reference).startswith('local-cache-scan-')

    def store_evidence(self, evidence_data, tenant_id=None, investigation_id=None):
        """Upsert one tenant-scoped case document. Returns a reference string."""
        tenant_id = tenant_id or evidence_data.get('tenant_id')
        scan_id = self._require_identity(tenant_id, evidence_data.get('scan_id'))
        investigation_id = investigation_id or evidence_data.get('investigation_id')

        document = redact_document(dict(evidence_data))
        document.pop('_id', None)
        document['tenant_id'] = tenant_id
        document['scan_id'] = scan_id
        if investigation_id:
            document['investigation_id'] = str(investigation_id)
        document['schema_version'] = SCHEMA_VERSION
        document['updated_at'] = datetime.now(timezone.utc).isoformat()

        self.last_store_durable = False
        self.last_document = document
        self._fallback_cache.put(tenant_id, scan_id, document)
        local_ref = f"{LOCAL_CACHE_PREFIX}{tenant_id}:{scan_id}"

        if not self.is_available():
            logger.info("MongoDB offline: evidence for scan %s kept in volatile cache only", scan_id)
            return local_ref
        try:
            result = self.collection.update_one(
                {'tenant_id': tenant_id, 'scan_id': scan_id},
                {'$set': document, '$setOnInsert': {'created_at': document['updated_at']}},
                upsert=True,
            )
            if getattr(result, 'upserted_id', None):
                ref = str(result.upserted_id)
            else:
                found = self.collection.find_one({'tenant_id': tenant_id, 'scan_id': scan_id}, {'_id': 1})
                ref = str(found['_id']) if found else None
            if not ref:
                return local_ref
            self.last_store_durable = True
            return ref
        except PyMongoError as exc:
            self._handle_operation_error(exc, 'write', scan_id)
            return local_ref

    def sync_document(self, document, tenant_id):
        """Replay a queued (already redacted) document into the original collection.

        Idempotent upsert on (tenant_id, scan_id). Never overwrites a newer document
        (``updated_at`` ordering guard). Returns (outcome, reference) with outcome
        'STORED' (written and read back), 'SUPERSEDED' (MongoDB holds a newer
        version) or raises ValueError / PyMongoError.
        """
        if not isinstance(document, dict):
            raise ValueError('queued document is not an object')
        if document.get('tenant_id') != tenant_id:
            raise ValueError('queued document tenant does not match the tenant being synchronized')
        scan_id = self._require_identity(tenant_id, document.get('scan_id'))
        if not self.is_available():
            raise ConnectionError('MongoDB is not available')
        updated_at = str(document.get('updated_at') or '')
        identity = {'tenant_id': tenant_id, 'scan_id': scan_id}
        try:
            existing = self.collection.find_one(identity, {'_id': 1, 'updated_at': 1})
            if existing and str(existing.get('updated_at') or '') > updated_at:
                return 'SUPERSEDED', str(existing['_id'])
            body = dict(document)
            body.pop('_id', None)
            body['forensic_recovered_from_outbox'] = True
            self.collection.update_one(identity, {'$set': body, '$setOnInsert': {'created_at': updated_at}},
                                       upsert=True)
            stored = self.collection.find_one(identity, {'_id': 1, 'updated_at': 1})
        except PyMongoError as exc:
            self._handle_operation_error(exc, 'outbox-sync', scan_id)
            raise
        if not stored or str(stored.get('updated_at') or '') < updated_at:
            raise ConnectionError('read-back did not return the synchronized document')
        return 'STORED', str(stored['_id'])

    def get_evidence(self, scan_id, tenant_id=None):
        """Return the tenant's own evidence document, or None. Never returns legacy/quarantined docs."""
        scan_id = self._require_identity(tenant_id, scan_id)
        if self.is_available():
            try:
                doc = self.collection.find_one({'tenant_id': tenant_id, 'scan_id': scan_id,
                                                'quarantined': {'$ne': True}})
                if doc:
                    if '_id' in doc:
                        doc['_id'] = str(doc['_id'])
                    return doc
            except PyMongoError as exc:
                self._handle_operation_error(exc, 'read', scan_id)
        return self._fallback_cache.get(tenant_id, scan_id)

    def exists(self, scan_id, tenant_id):
        scan_id = self._require_identity(tenant_id, scan_id)
        if not self.is_available():
            return False
        try:
            return self.collection.count_documents({'tenant_id': tenant_id, 'scan_id': scan_id}, limit=1) > 0
        except PyMongoError as exc:
            self._handle_operation_error(exc, 'exists-check', scan_id)
            return False

    def delete_evidence(self, scan_id, tenant_id=None):
        """Delete one tenant's document (test cleanup only)."""
        scan_id = self._require_identity(tenant_id, scan_id)
        self._fallback_cache.delete(tenant_id, scan_id)
        if self.is_available():
            try:
                self.collection.delete_one({'tenant_id': tenant_id, 'scan_id': scan_id})
            except PyMongoError:
                return False
        return True

    # ------------------------------------------------------------------
    # Index + legacy maintenance (explicit operator action only)
    # ------------------------------------------------------------------
    def ensure_indexes(self):
        if not self.is_available():
            raise RuntimeError('MongoDB is not available')
        names = []
        for spec in INDEX_SPECS:
            options = {k: v for k, v in spec.items() if k != 'keys'}
            names.append(self.collection.create_index(spec['keys'], **options))
        return names

    def iter_legacy_documents(self, limit=1000):
        """Documents without tenant scoping (written before Phase 1)."""
        if not self.is_available():
            return iter(())
        cursor = self.collection.find({'tenant_id': {'$exists': False}},
                                      {'_id': 1, 'scan_id': 1, 'url': 1, 'quarantined': 1}).limit(int(limit))
        return iter(cursor)

    def backfill_legacy_owner(self, document_id, tenant_id, investigation_id=None):
        """Assign ownership to a legacy document only if it is still unscoped."""
        if not is_valid_tenant_id(tenant_id):
            raise ValueError('valid tenant_id required')
        update = {'tenant_id': tenant_id, 'legacy_backfilled_at': datetime.now(timezone.utc).isoformat(),
                  'quarantined': False}
        if investigation_id:
            update['investigation_id'] = str(investigation_id)
        result = self.collection.update_one({'_id': document_id, 'tenant_id': {'$exists': False}},
                                            {'$set': update})
        return result.modified_count == 1

    def quarantine_legacy_document(self, document_id, reason):
        """Mark a legacy document as quarantined (non-destructive)."""
        result = self.collection.update_one(
            {'_id': document_id, 'tenant_id': {'$exists': False}},
            {'$set': {'quarantined': True, 'quarantine_reason': str(reason)[:300],
                      'quarantined_at': datetime.now(timezone.utc).isoformat()}})
        return result.modified_count == 1
