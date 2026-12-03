"""
Replay forensic evidence queued in tenant databases into MongoDB (outage recovery).

Each tenant's ``pari_forensic_outbox`` rows are upserted into the original
collection on (tenant_id, scan_id), verified by read-back, and the scan's
forensic_status becomes STORED. Idempotent: safe to run repeatedly (e.g. on a
schedule or after an Atlas outage). Never deletes evidence or scans.

    python manage.py sync_forensic_outbox --all-tenants
    python manage.py sync_forensic_outbox --tenant user:5 --dry-run
"""
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Replay queued forensic evidence from tenant databases into MongoDB."

    def add_arguments(self, parser):
        parser.add_argument('--tenant', help="Tenant id ('guest' or 'user:<id>')")
        parser.add_argument('--all-tenants', action='store_true')
        parser.add_argument('--dry-run', action='store_true', help='Only report queued counts')
        parser.add_argument('--limit', type=int, default=500)

    def handle(self, *args, **options):
        from User.models import UserDatabaseRegistry
        from User.security.tenancy import resolve_existing_tenant_alias
        from User.services.nikhil import forensic_outbox
        from User.services.nikhil.mongodb_repository import MongoDBRepository

        if options.get('tenant'):
            tenants = [options['tenant']]
        elif options.get('all_tenants'):
            tenants = ['guest'] + [f"user:{r.user_id}" for r in UserDatabaseRegistry.objects.using('default')
                                   .filter(status='active').order_by('user_id')]
        else:
            raise CommandError('Specify --tenant or --all-tenants')

        repo = MongoDBRepository()
        self.stdout.write(f"MongoDB available={repo.is_available()}")
        for tenant_id in tenants:
            alias = resolve_existing_tenant_alias(tenant_id)
            if alias is None:
                self.stdout.write(self.style.WARNING(f"{tenant_id}: no active tenant database; skipped"))
                continue
            pending = forensic_outbox.pending_count(alias)
            if pending is None:
                self.stdout.write(self.style.WARNING(f"{tenant_id}: outbox table missing (run migrations)"))
                continue
            if options['dry_run'] or not pending:
                self.stdout.write(f"{tenant_id}: {pending} queued")
                continue
            summary = forensic_outbox.sync_pending(alias, repo=repo, limit=options['limit'])
            self.stdout.write(f"{tenant_id}: {summary}")
