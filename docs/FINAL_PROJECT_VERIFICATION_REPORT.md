# MaliciousBot — Final Project Verification Report

Date: 2026-12-03. Scope: local MySQL backup and migration, DBMS repository update, test stabilization,
end-to-end verification, MongoDB connectivity, branch synchronization. Phase 2 AIML work is **not**
implemented and was not started. Terminology: **Primary Analysis** (Random Forest URL classifier) and
**Secondary Deep Analysis** (evidence investigation). Database identifiers (`pari_*`, `nikhil_db`) are unchanged.

## 1. Readiness summary

| Area | Status | Evidence |
|---|---|---|
| Local MySQL backups (2 sets) | PASS | restored into scratch DBs; row counts and table checksums identical (§2) |
| Local migrations 0012, 0013, 0014 on all 5 databases | PASS | per-alias run, no row decreases, 0 FK orphans (§3) |
| Automated tests (isolated SQLite, scratch MySQL, deployment) | PASS | §6 |
| Browser end-to-end flow | PASS on **scratch** MySQL with an in-process server; outbound DNS disabled | §7 |
| Read-only checks on the real local databases | PASS | pages, static assets, tenant reads; row counts unchanged (§7) |
| Real scan on migrated real data | PASS — scan 112 ran on the **AIML copy at `ee7e765`** (integrated code before this stabilization), not on DBMS `main` | §7 |
| Application on `localhost:8000` from DBMS `main` | see §12 | |
| Gemini / OpenRouter, live threat intelligence, Playwright screenshots | **NOT VERIFIED LIVE** — mocked or disabled in every automated run (`VISUAL_ANALYSIS_ENABLED=false` in the scratch runs) | mocked unit/regression tests only |
| Analyst review, transaction rollback | Verified by unit tests only (`test_analyst_finalizes_needs_review_decision`, `test_failure_rolls_back_everything_and_marks_failed`), not end-to-end | §6 |
| MongoDB Atlas ping, storage, retrieval | **BLOCKED** — outbound TCP 27017 dropped by the network (packet trace, §5); MongoDB is **not** operational from this laptop | §5 |
| MongoDB synthetic insert/read/update/cleanup (task items 9–10) | **BLOCKED** — not executed (no TCP connection) | §5 |
| Production (Render / Aiven) | NOT TOUCHED — needs backup + gated migration | §9 |

The project works locally with MySQL and degrades safely without MongoDB. It is **not** declared production-ready:
live MongoDB persistence, live provider calls and the production migration remain unverified.

## 2. Backups

Location (outside every Git directory): `P:\DBMS EL\mysql_backups\<timestamp>\`, one SQL file per database plus
`SHA256SUMS.txt`. Command options: `mysqldump --single-transaction --routines --triggers --events --hex-blob
--set-gtid-purged=OFF --default-character-set=utf8mb4 --no-tablespaces --databases <db>`; credentials came from a
temporary option file, never from the command line.

| Set | Taken before | core | guest | user_000005 | user_000082 | user_000083 |
|---|---|---|---|---|---|---|
| `20261203_130336` | migrations 0012/0013 | 50,384 B | 283,670 B | 66,457 B | 27,520 B | 31,544 B |
| `20261203_142552` | migration 0014 | 51,283 B | 295,822 B | 82,175 B | 28,436 B | 32,593 B |

SHA-256 prefixes — set 1: `89b94214 786cd292 df9e4bde dec244b8 785304a3`; set 2: `98f63ccc 912c50ce af1d6ce1
609c4465 cf40bd42` (same column order). Every dump ended with "Dump completed".

**Restore verification:** each dump of both sets was restored into a scratch database (`mbrestore_*`); every
table's row count and `CHECKSUM TABLE` value matched the source (5/5 databases, both sets). The scratch copies of
set 1 were also used to rehearse the migration before the real run; all scratch databases were dropped afterwards.
No further MaliciousBot tenant databases exist beyond the five listed (registry: users 5, 82, 83).

## 3. Migration results (local MySQL 8.0.44)

The router keeps `default` (core) for control tables and the registry; `guest_db` and each `user_<id>` hold the
application tables. Migrations were therefore applied **per database alias** (core, guest and every registered
tenant), not with a single `migrate`.

| Database | Before → after (total rows) | Changes | Checks |
|---|---|---|---|
| maliciousbot_core | 242 → 246 (+0014: 247) | `auth_permission` 88→90 (new model permissions), `django_migrations` +3 | 0 FK orphans |
| maliciousbot_guest | 2,116 → 2,128 | `pari_domain` 481→491, `django_migrations` +3 | 191 scans, 191 unique `investigation_id`; 19 Mongo references kept; 0 orphans |
| maliciousbot_user_000005 | 285 → 287 | `django_migrations` +3 | 38 scans (now 44 after the user's own later scans), all unique `investigation_id`; 5 Mongo references kept |
| maliciousbot_user_000082 | 51 → 53 | `django_migrations` +3 | empty tenant, schema current |
| maliciousbot_user_000083 | 74 → 76 | `django_migrations` +3 | 2 scans, unique ids; 1 Mongo reference kept |

* **No table lost a row.** Users (3), scans, predictions, features, fallback results, final decisions, indicators
  and history rows are all present; scan status distributions are identical before and after.
* **Domain normalization (0013):** guest `pari_domain` +10 rows — old label rows that merged several registered
  domains (e.g. one `google` row for `google.com` and `google.co.in`) were split; URLs were re-pointed, nothing was
  deleted. Rows still without a suffix: reserved `.example` test hosts (23), single-label rows with no URLs to verify
  them (64, left unchanged by design), IP literals (2).
* **`forensic_status` (0012/0013):** scans with fallback results became `PENDING` (legacy evidence awaiting the
  MongoDB audit), others `NOT_APPLICABLE`.
* Unique index `pari_scan_investigation_id_..._uniq` exists in every tenant; foreign-key orphan scan (all declared
  FKs) found none; a second `migrate` on every alias reported "No migrations to apply".
* 0014 changes only field choices (no SQL).
* New-tenant provisioning was verified on scratch MySQL (fresh bootstrap records every migration through 0014 and
  the browser test registers a user whose tenant database is created and used).

## 4. DBMS repository update

* The previous development server was stopped before the backup (it could not be stopped gracefully on Windows;
  the process tree was terminated after the graceful attempt was refused).
* Working tree inspected: no tracked changes; ignored files (`.env`, `.venv_canonical`, `db.sqlite3`, screenshots,
  `staticfiles`, `tests_local`) verified not to be tracked by `main`, then `git checkout main` (fast-forward
  only). Dependencies: `pip check` clean; interpreter `.venv_canonical` (Python 3.12.4, Django 5.2.13).

## 5. MongoDB connectivity

| Check | Result |
|---|---|
| `.env` / `MONGODB_URI` | loaded; `mongodb+srv`, credentials present, database and collection set |
| DNS SRV / TXT | 3 SRV records; TXT `authSource=admin&replicaSet=…` |
| TCP 27017 to the three Atlas nodes | **timeout** |
| TCP 27017 to an unrelated public test server (portquiz.net) | **timeout**; 443 and 8080 open |
| Local firewall / proxy | no proxy; the only outbound block rules apply to a different local account (Codex sandbox SID …-1004), not the user (…-1001) |
| TLS, authentication, `nikhil_db` access, synthetic insert/read/update/cleanup | not reachable — cannot be executed until TCP succeeds |

**Packet-level evidence (Npcap capture and TCP traceroute with scapy, non-admin, on network "RVCE", gateway
172.17.15.254):**

| Probe | SYN leaves the laptop | Reply |
|---|---|---|
| Atlas node (159.41.x.x) TCP 27017 | yes — 3 SYNs captured on the Wi-Fi interface | none (no SYN-ACK, RST or ICMP) |
| portquiz.net TCP 27017 | yes — 3 SYNs | none |
| portquiz.net TCP 443 (control) | yes | SYN-ACK, connected |

TCP traceroute to the **same Atlas IP**: port 443 → `172.17.15.254` → `172.16.0.4` → `220.158.157.161` (upstream ISP)
→ further hops; port 27017 → `172.17.15.254` → `172.16.0.4` → no response at any later hop.

**Root cause:** TCP 27017 is dropped by the network immediately after the campus edge router `172.16.0.4`; packets
never reach Atlas, so cluster health is not involved. Windows Firewall (block rules apply only to another local
account), Windows Defender, routing (single default route via Wi-Fi), proxy (none) and adapter filters (only the
Npcap capture driver) were ruled out because the SYNs are seen leaving the interface. The earlier "Parikshith"
hotspot also blocked 27017 (earlier probes), most likely because the phone was itself on the campus Wi-Fi or its
carrier filters the port; that path was not packet-traced. DNS, `.env`, credentials and application code are
correct. Atlas status, Render connectivity and Atlas authentication could not be checked (no Atlas/Render API
access from this machine; authentication needs TCP first). The Atlas access list currently allows 0.0.0.0/0
(set by the user); narrow it once a stable network is in use.

**Actions:** a phone hotspot on **mobile data** (phone Wi-Fi off), ask RVCE IT to allow outbound TCP 27017 to
`*.mongodb.net`, or (if campus policy permits) a
free VPN such as Cloudflare WARP, restart the server, and submit an uncertain URL: the result page then reports the
evidence as stored in MongoDB instead of "cache only" (a PyMongo `admin.command('ping')` with the same URI should
also return `ok`).

**Application behaviour while blocked (verified):** one connection attempt, then exponential back-off; evidence kept
in the tenant-scoped cache and reported as `CACHE_ONLY`; MySQL classification still saved. Connection reuse,
back-off and tenant-scoped identities are covered by the regression suite with a fake collection.

## 6. Tests

Reproduce (from the project root; `tests_local/` and its `_verification_tools/` are git-ignored, local only):
```
python manage.py test User.tests regression_tests --settings=MaliciousBot.settings_test
python manage.py test User.test_deployment          # exclude test_options_are_an_ssl_context_pyMySQL_accepts offline
cd tests_local && set TL_PROJECT_ROOT=<project root> && set PYTHONPATH=_verification_tools
python -m pytest -p tl_mysql_plugin -q <test files>   # creates/drops mbtest_* scratch databases
```

| Suite | Environment | Passed | Failed | Skipped | Blocked |
|---|---|---|---|---|---|
| `User.tests` (Phase 1) | isolated SQLite | 140 | 0 | 0 | — |
| `regression_tests` (reliability + integration) | isolated SQLite | 62 | 0 | 0 | — |
| `User.test_deployment` | default settings, no DB writes (verified) | 78 | 0 | 0 | 1 excluded: connects to external Aiven host |
| `tests_local` (git-ignored), 23 files | scratch MySQL `mbtest_*`, outbound DNS refused | 296 | 0 | 0 | 2 files: `test_browser_e2e.py` (writes to live DB, submits a phishing-looking URL) and `test_live_nptel_and_apis.py` (real websites/providers) |
| Browser end-to-end (Playwright) | scratch MySQL, in-process server | 2 | 0 | 0 | — |
| `check`, `makemigrations --check`, `compileall`, `git diff --check` | — | clean | | | |

**Earlier "9 MySQL failures + 1 import error" resolved:** the 9 were environment-only (MySQL-specific SQL such as
`GROUP_CONCAT … SEPARATOR`, `FIELD()`, and real tenant databases); all pass on scratch MySQL. `test_routing.py`
ran its body at import (writing to the configured DB, depending on a real `mp3raid.com` row); it is now a
TestCase with its own fixtures. The same treatment was applied to `test_api_direct.py`, `test_validation.py` and
`test_nikhil.py` (the last ran a live investigation on the first real scan in the database and called `exit()`
during collection). Stale tests that expected pre-Phase-1 behaviour (fetching `127.0.0.1`, tenant-less MongoDB
calls, unauthenticated worker API) now assert the secure behaviour. Originals are kept as
`*.pre-integration.bak`. No assertion was weakened and no test was skipped to obtain a pass.

## 7. End-to-end verification

**Browser run (scratch MySQL, real application, Chromium):** home and public pages, static assets (no 4xx), weak
password rejected at registration, registration provisions a tenant database, wrong-password login refused, login,
loading indicator present, confident Primary Analysis scan (1.75 s; `CONFIDENT`, prediction, features and
`CONFIDENT_ML` final decision persisted), uncertain scan through Secondary Deep Analysis (2.9 s; `COMPLETED`, unique
`investigation_id`, final decision not Benign because evidence was unavailable, history row linked), double-click
and page refresh each created exactly one scan, investigation detail 200 for the owner and 404 for another user,
history page, POST logout, admin login and dashboard listing tenant rows, normal user refused the dashboard.

**Real databases (read-only):** every public page renders (`/`, `/login`, `/register`, `/predict`, `/status`,
`/health`; `/data` and `/adminhome` redirect to login), 19/19 homepage static assets served, Primary Analysis model
trains on the 400-URL dataset (4 classes), all tenants readable; row counts identical before and after the check.

**A real scan by the user (scan 112, user 5) on the migrated database, made through the AIML copy (`ee7e765`):** Primary Analysis Defacement 65.3%
(< 0.75) → Secondary Deep Analysis → Unknown / `NEEDS_REVIEW`; features and 2 indicators persisted; forensic status
`CACHE_ONLY` with no MongoDB reference recorded (correct while MongoDB is unreachable); history row linked to the scan.

Gemini/OpenRouter, live threat-intelligence providers and Playwright screenshots were **not** exercised live in
any automated run (mocked or disabled by design); only their mocked tests passed.

## 8. Bugs fixed in this stabilization

1. **Isolated test settings re-read the real `.env`:** `settings_test` removed `MONGODB_URI` and API keys, but
   `settings.py` re-adds them via `setdefault`, so on a developer machine the "isolated" suites held live
   credentials. Now set to empty strings.
2. **Primary Analysis training depended on the working directory** (`static/dataset/Phishing.csv` relative path);
   started from another directory, the model silently failed to train. Now anchored to `BASE_DIR`.
3. **Production cookies:** Secure cookies now default on in production runtimes even if `DEBUG` is set.
4. **`NOT_CONFIGURED` forensic status was silently dropped** (missing choice), leaving scans `PENDING` forever when
   MongoDB is not configured. Added the choice (migration 0014) with a regression test.
5. Local test-suite fixes described in §6.

**Known pre-existing limitation (not changed):** deleting an auth user through the Django ORM/admin fails because
related scans live in tenant databases (cross-database relation).

## 9. Remaining blockers

1. MongoDB: network blocks TCP 27017 (§5).
2. Production: back up the Aiven databases, then deploy once with `ALLOW_BUILD_MIGRATIONS=true` (applies 0012–0014),
   then set it back to `false`. `render.yaml` has `autoDeploy: false`; confirm in the Render dashboard.
3. `test_browser_e2e.py` / `test_live_nptel_and_apis.py` need a live server and real external sites; not run by policy.

## 10. Recovery

Stop the application, then for each database restore the matching file (set 1 = state before any migration,
set 2 = state before 0014):
```
mysql --defaults-extra-file=<option file> < "P:\DBMS EL\mysql_backups\20261203_130336\maliciousbot_guest_20261203_130336.sql"
```
Each file contains `CREATE DATABASE IF NOT EXISTS` + `USE`; restoring over a live database replaces its tables with
the backed-up contents (drop the database first for an exact copy). Verify with `sha256sum -c SHA256SUMS.txt`
before restoring. Code rollback: check out `ee7e765` (pre-stabilization) or `31e07ed` (Phase 1); migrations 0012–0014
are additive and old code ignores the extra columns.

## 11. Branches and repositories

Final commit hashes are recorded in the closing report of this task after the push is verified with
`git ls-remote`. `main`, `branch1`, `branch2` and `fix/investigation-reliability` are updated by fast-forward only;
`master`, `parik`, `nikhil`, the `backup/*` refs and the `phase1-complete` tag are preserved.

## 12. Application on localhost and final synchronization

* Code commit `fb1f32a` is on `main`, `branch1`, `branch2` and `fix/investigation-reliability` on GitHub
  (fast-forward pushes, verified with `git ls-remote`); this report section is added by the following docs commit.
* DBMS copy: `main` checked out, local `branch1`, `branch2`, `fix/investigation-reliability` and
  `fix/final-stabilization` fast-forwarded; `.env`, backups, `backup/*` refs and the `phase1-complete` tag preserved.
* AIML copy: `branch1` fast-forwarded on a clean tree; local `main` and `branch2` updated; `.env` and the untracked
  `CODEBASE_ANALYSIS.md` preserved.
* **Running application:** the user's development server from the AIML copy (`127.0.0.1:8000`) auto-reloaded onto
  `fb1f32a` at 14:40. Verified over HTTP: `/`, `/login`, `/register`, `/predict`, `/adminlogin`, `/status`, `/health`
  and `/static/css/style.css` return 200; `/data` → `/login` and `/adminhome` → `/adminlogin` when anonymous;
  `/status` reports `operational` with database `OK`. A separate server from the DBMS copy was not started because
  port 8000 is in use by that server (starting it needs that one stopped first).
* Scratch databases removed: `mbtest_core`, `mbtest_guest`, `mbtest_user_000001`, `mbtest_user_000002`,
  `mbtest_user_000005`, `mbtest_user_000082` (all created by the test runs). Remaining: the five `maliciousbot_*`
  databases. The temporary MySQL option file was deleted.
