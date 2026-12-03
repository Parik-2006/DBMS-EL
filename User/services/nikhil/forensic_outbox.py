"""
Durable, tenant-isolated retry queue for forensic evidence (MongoDB outage recovery).

Before: when MongoDB was unreachable the evidence document was kept only in a
per-process LRU cache (forensic_status CACHE_ONLY). A restart lost it and
``reconcile_scans`` could only mark the scan MISSING.

Now the redacted document is also written to ``pari_forensic_outbox`` in the
tenant's own database (forensic_status QUEUED). Synchronization replays it into
the original Atlas collection with an idempotent (tenant_id, scan_id) upsert that
never overwrites a newer document, verifies it by reading it back, and only then
sets forensic_status STORED.

Tenant isolation: rows live in the tenant database, the tenant id used for the
upsert is derived server-side from the database alias, and a row or document whose
tenant does not match is rejected (FAILED) instead of being written.

Absent table (a tenant database not yet migrated): enqueue returns False and the
caller keeps the previous CACHE_ONLY behaviour; nothing raises.
"""
import hashlib
import json
import logging

from django.db import DatabaseError, transaction
from django.db.models import Q
from django.utils import timezone

logger = logging.getLogger(__name__)

MAX_ERROR_CHARS = 255


def _serialize(document):
    return json.dumps(document, default=str, sort_keys=True, separators=(',', ':'))


def enqueue(db_alias, scan_id, tenant_id, investigation_id, document):
    """Durably queue a document that MongoDB did not accept. Returns True on success."""
    from User.models import ForensicOutbox, Scan
    from User.security.tenancy import is_valid_tenant_id, tenant_id_for_alias
    if not is_valid_tenant_id(tenant_id) or not isinstance(document, dict):
        return False
    if tenant_id_for_alias(db_alias) != tenant_id:
        logger.error("Forensic outbox: tenant %s does not own database alias for scan %s", tenant_id, scan_id)
        return False
    if document.get('tenant_id') != tenant_id:
        logger.error("Forensic outbox: refusing document whose tenant does not match scan %s", scan_id)
        return False
    try:
        payload = _serialize(document)
        updated_at = str(document.get('updated_at') or '')
        with transaction.atomic(using=db_alias):
            scan = Scan.objects.using(db_alias).select_for_update().get(id=scan_id)
            row = ForensicOutbox.objects.using(db_alias).filter(scan=scan).first()
            if row is not None and row.status == 'PENDING' and row.document_updated_at > updated_at:
                return True  # a newer version is already queued: keep it
            values = {
                'tenant_id': tenant_id,
                'investigation_id': str(investigation_id or '')[:36],
                'payload': payload,
                'document_updated_at': updated_at[:40],
                'payload_sha256': hashlib.sha256(payload.encode('utf-8')).hexdigest(),
                'status': 'PENDING',
                'last_error': '',
                'synced_at': None,
            }
            if row is None:
                ForensicOutbox.objects.using(db_alias).create(scan=scan, **values)
            else:
                for key, value in values.items():
                    setattr(row, key, value)
                row.save(using=db_alias)
        return True
    except DatabaseError as exc:
        # Most likely the tenant database has not been migrated yet (no table).
        logger.warning("Forensic outbox unavailable for scan %s on %s: %s", scan_id, db_alias, type(exc).__name__)
        return False
    except Exception as exc:  # never break an investigation because of the queue
        logger.error("Forensic outbox enqueue failed for scan %s: %s", scan_id, type(exc).__name__)
        return False


def sync_pending(db_alias, repo=None, limit=50):
    """Replay PENDING rows of one tenant database. Returns a summary dict."""
    from User.models import ForensicOutbox, Scan, ScanFallbackResult
    from User.security.tenancy import tenant_id_for_alias
    from User.services.nikhil.mongodb_repository import MongoDBRepository

    summary = {'stored': 0, 'superseded': 0, 'failed': 0, 'deferred': 0, 'table_missing': False}
    repo = repo or MongoDBRepository()
    expected_tenant = tenant_id_for_alias(db_alias)
    try:
        rows = list(ForensicOutbox.objects.using(db_alias).filter(status='PENDING').order_by('id')[:limit])
    except DatabaseError:
        summary['table_missing'] = True
        return summary
    for row in rows:
        if not repo.is_available():
            summary['deferred'] += 1
            continue
        row.attempts += 1
        try:
            if row.tenant_id != expected_tenant:
                raise ValueError('outbox row tenant does not match the tenant database')
            document = json.loads(row.payload)
            if int(document.get('scan_id', -1)) != row.scan_id:
                raise ValueError('queued document scan_id does not match the outbox row')
            outcome, reference = repo.sync_document(document, tenant_id=expected_tenant)
        except ValueError as exc:
            row.status = 'FAILED'
            row.last_error = str(exc)[:MAX_ERROR_CHARS]
            row.save(using=db_alias)
            summary['failed'] += 1
            continue
        except Exception as exc:  # outage again: stays PENDING for the next run
            row.last_error = f"{type(exc).__name__}"[:MAX_ERROR_CHARS]
            row.save(using=db_alias)
            summary['deferred'] += 1
            continue
        with transaction.atomic(using=db_alias):
            row.status = 'SYNCED' if outcome == 'STORED' else 'SUPERSEDED'
            row.mongo_reference = (reference or '')[:100]
            row.synced_at = timezone.now()
            row.last_error = ''
            row.payload = ''  # the document now lives in MongoDB (verified by read-back)
            row.save(using=db_alias)
            Scan.objects.using(db_alias).filter(id=row.scan_id).update(forensic_status='STORED')
            ScanFallbackResult.objects.using(db_alias).filter(scan_id=row.scan_id).filter(
                Q(mongo_document_reference__isnull=True) | Q(mongo_document_reference='')).update(
                mongo_document_reference=(reference or '')[:100])
        summary['stored' if outcome == 'STORED' else 'superseded'] += 1
    return summary


def pending_count(db_alias):
    from User.models import ForensicOutbox
    try:
        return ForensicOutbox.objects.using(db_alias).filter(status='PENDING').count()
    except DatabaseError:
        return None
