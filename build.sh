#!/usr/bin/env bash
# Exit on error
set -o errexit

# Install requirements
pip install -r requirements.txt

# Install the Chromium browser used by VisualAnalyzer.
# Render's native Python build image does not allow Playwright to switch to root
# for --with-deps, so install the browser binary without OS package installation.
# The Render image supplies the runtime libraries needed by Chromium.
export PLAYWRIGHT_BROWSERS_PATH=0
python -m playwright install chromium

# Collect static files
python manage.py collectstatic --noinput

# ---------------------------------------------------------------------------
# Deployment gate for schema changes.
# A deploy must never apply new migrations to the production databases without
# an explicit decision (backup taken, migration plan reviewed). If the core or
# guest database has unapplied migrations and ALLOW_BUILD_MIGRATIONS is not
# "true", the build stops HERE, before any schema change; Render then keeps the
# currently live deployment running. To proceed: back up the Aiven databases,
# set ALLOW_BUILD_MIGRATIONS=true in the Render dashboard, redeploy, and unset
# it afterwards. Per-user tenant databases are migrated on first access by the
# new code (User.db_manager.reconcile_user_database_migrations), so they are
# covered by the same decision. See docs/COMPLETE_INTEGRATION_REPORT.md.
# ---------------------------------------------------------------------------
if [ "${ALLOW_BUILD_MIGRATIONS:-false}" != "true" ]; then
  pending=0
  python manage.py migrate --check --noinput >/dev/null 2>&1 || pending=1
  python manage.py migrate --check --noinput --database=guest_db >/dev/null 2>&1 || pending=1
  if [ "$pending" = "1" ]; then
    echo "DEPLOYMENT GATE: unapplied database migrations detected:" >&2
    python manage.py showmigrations --plan User 2>/dev/null | grep '\[ \]' >&2 || true
    echo "Refusing to migrate production automatically. Back up the databases, then set" >&2
    echo "ALLOW_BUILD_MIGRATIONS=true and redeploy. The live deployment is unchanged." >&2
    exit 1
  fi
fi

# Run migrations for core (default) database
python manage.py migrate --noinput

# Run migrations for guest_db
python manage.py migrate --database=guest_db --noinput

# Shared rate-limit cache table (no-op unless CACHE_BACKEND=database) and role groups
python manage.py createcachetable
python manage.py setup_roles
