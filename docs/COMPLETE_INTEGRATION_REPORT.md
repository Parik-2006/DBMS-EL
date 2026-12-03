# MaliciousBot — Complete Branch Integration Report

Date: 2026-12-03. Integration branch: `integration/maliciousbot-complete`.
Terminology: **PRIMARY ANALYSIS** = Random Forest URL classifier; **SECONDARY DEEP ANALYSIS** = evidence-based
investigation for uncertain URLs. Database, package and API identifiers (`pari_scan`, `pari_prediction`,
`nikhil_db`, `User/services/nikhil/`, `NikhilService`) are intentionally unchanged. Nikhil Nayak is named only as
a project member.

---

## 1. Scope
Consolidate `main`, `branch1` (Phase 1), `branch2` (Phase 2, if present), `fix/investigation-reliability`, and check
`parik` / `nikhil` for missing work; resolve conflicts; verify databases, tests and performance; update
documentation; publish `main`, `branch1`, `branch2` and `fix/investigation-reliability` on GitHub without force
pushes or history rewrites.

## 2. Executive summary
* Phase 1 (`branch1`) and the investigation-reliability fixes are merged into one tested line. Nothing from either
  side was dropped (§8).
* **Phase 2 is not implemented.** No `branch2` existed locally or on GitHub, and no Phase 2 artefacts exist (§5).
  `branch2` is created from the integrated commit as the starting point for Phase 2 and contains no Phase 2 work.
* Four defects found during integration were fixed: external-provider guard failing open, missing executable bit
  on `build.sh`, serial reverse DNS on the critical path, stale tests that expected pre-Phase-1 behaviour.
* Tests: 138 Phase 1 + 61 reliability/integration (isolated SQLite) and 78 deployment tests pass. MySQL fresh
  install and 0011→0013 upgrade were verified on a scratch MySQL 8.0.44 database that was dropped afterwards.
* MongoDB Atlas could not be verified live: the development network blocks outbound TCP 27017 (§13).
* Production is protected by a migration gate in `build.sh` and `autoDeploy: false` (§15).

## 3. Repositories and refs audited
| Location | Checked-out branch at start | Notes |
|---|---|---|
| `P:\DBMS EL\diploma-project` | `fix/investigation-reliability` | reliability work (uncommitted at start; committed as `24e9871`); local `main` = `e80a36d` (2 behind `origin/main`) |
| `P:\AIML EL\diploma-project` | `branch1` (`31e07ed`) | untracked `CODEBASE_ANALYSIS.md` (kept); no `.env`; local `main` = `d8ec6a5` (28 behind) |
| GitHub `origin` | — | `main bfbe4ac`, `branch1 31e07ed`, `master bbed059`, `nikhil 576ebd2`, `parik ffb0a70` |

* `parik`, `nikhil` and `origin/main` are ancestors of `branch1`: they contain no work missing from the integration.
* `master` (`bbed059`, "first commit") is an unrelated history of the original baseline; nothing to merge.
* No stashes, no GitHub Actions workflows.
* Safety refs created before any change (DBMS repo): `backup/main-local-e80a36d`, `backup/origin-main-bfbe4ac`,
  `backup/branch1-31e07ed`, `backup/reliability-base-e80a36d`; annotated tag `phase1-complete` → `31e07ed`.

## 4. Branch table
| Branch | Before | After (GitHub) | Content |
|---|---|---|---|
| `main` | `bfbe4ac` | integrated tip (fast-forward) | Phase 1 + reliability + integration fixes |
| `branch1` | `31e07ed` | integrated tip (fast-forward) | Phase 1, now including reliability fixes |
| `branch2` | did not exist | integrated tip (new) | Baseline for Phase 2; **no Phase 2 work** |
| `fix/investigation-reliability` | local only (`24e9871`) | integrated tip | reliability fixes merged into Phase 1 |
| `master`, `parik`, `nikhil` | unchanged | unchanged | historical |

All updates are fast-forwards: `bfbe4ac` and `31e07ed` are ancestors of the integrated tip.

## 5. Phase 2 status
Not implemented. Evidence: no `branch2` ref anywhere; no serialized models (`*.pkl`, `*.joblib`), no SHAP, LightGBM or
other Phase 2 dependencies; the "Phase 2" wording in `docs/DATABASE.md` refers to the earlier `pari_scan_features`
schema phase, not to MaliciousBot Phase 2. Nothing in this integration claims Phase 2 functionality.

## 6. Integration method
1. Committed the reliability work on `fix/investigation-reliability` (`24e9871`, parent `e80a36d`).
2. Created a separate worktree on `integration/maliciousbot-complete` from `origin/branch1` (`31e07ed`).
3. `git merge --no-ff fix/investigation-reliability` → `62f2785`; every conflict resolved by hand (§7).
4. Follow-up commits: `3ce89e8` deployment gate; `17c0633` reverse-DNS overlap; `7bfb017` fail-closed provider
   guard; `20103a3` `build.sh` executable bit; final commit adds this documentation.
No `reset --hard`, `clean`, force push, branch deletion or blanket `-X ours/theirs` was used.

## 7. Conflict resolution (summary)
| File | Resolution |
|---|---|
| `User/views.py` | Phase 1 flow (tenant alias, `create_scan_record(db=)`, `mark_deep_analysis_started`, `process_fallback_result(db_alias=, tenant_id=)`, `mark_scan_failed`, history row linked to its scan) + reliability idempotency, 202 wait, truthful ML-unavailable 503, forensic notices |
| `User/security/outbound.py` | Phase 1 SSRF policy kept; body loop switched to `read1()` with total deadline; `SafeResponse.timed_out` |
| `User/services/nikhil/orchestration_service.py` | reliability pool/deadlines/completeness + Phase 1 tenant and `investigation_id` propagation; TI receives `db_alias`; private targets never sent externally |
| `nikhil_service.py`, `fallback_service.py` | Phase 1 identity checks + reliability `forensic_status` and incomplete guard |
| `mongodb_repository.py` | Phase 1 tenant-keyed documents, redaction, legacy handling + reliability shared client and back-off |
| `network_analyzer.py`, `webpage_analyzer.py`, `visual_analyzer.py` | Phase 1 pinned egress + reliability deadlines |
| `settings_test.py` | Phase 1 in-memory tenants + forced-off AI/TI flags |
| tests | reliability tests ported to Phase 1 contracts (tenants, outbound policy active; loopback fixture reached through an injected resolver/transport, not by weakening the policy) |

## 8. Feature-preservation matrix
| Feature | Origin | Status | Evidence |
|---|---|---|---|
| Registered-domain normalization, IP correlation | Phase 1 | kept | `test_domain_correlation` (20) |
| Tenant-alias transactions, rollback → FAILED | Phase 1 | kept | `test_persistence` (21) |
| Mongo tenant isolation, redaction, legacy quarantine | Phase 1 | kept + shared client | `test_tenant_isolation` (18), regression Mongo tests |
| SSRF policy, DNS pinning, redirect validation | Phase 1 | kept | `test_outbound_security` (31) |
| Auth/CSRF/ownership, roles, rate limits | Phase 1 | kept | `test_api_security` (23) |
| Hardening, redaction, safe migration script | Phase 1 | kept | `test_hardening` (25) |
| 10 PRIMARY ANALYSIS features, RF, 0.75 threshold, FinalClassifier | baseline | unchanged | `test_feature_vector_unchanged`, `test_final_classifier_rules_unchanged` |
| Duplicate-submission idempotency (cross-worker) | reliability | kept | 9 prediction-view tests |
| Total deadlines, no global socket timeout | reliability | kept | collector tests |
| Mongo back-off, `forensic_status` | reliability | kept | Mongo tests |
| Completeness guard (incomplete Benign → Unknown) | reliability | kept | completeness tests |
| Private target never sent to external providers | integration | new, fail-closed | 4 privacy tests |

## 9. Issues resolved during integration
1. **Provider guard failed open** — only `BLOCKED` disabled external lookups; a network TIMEOUT on `intranet.corp`
   would have sent it to ThreatFox/URLhaus and Gemini. Now fail-closed (`external_lookups_allowed`).
2. **`build.sh` lost its executable bit** (100755 → 100644 in `9a4a5a1`); restored, since `render.yaml` runs `./build.sh`.
3. **Reverse DNS serial on the critical path** — now overlaps HEAD and TLS inspection.
4. **Phase 1 test double lacked `read1()`** — added to the fake (no test-only production path).
5. **Stale tests** in the git-ignored `tests_local/` expected tenant-less Mongo calls; updated (§21).
6. **Build-time migrations** — `build.sh` refuses to apply pending migrations unless `ALLOW_BUILD_MIGRATIONS=true`.

## 10. Duplicate-submission idempotency
One-time `submission_token` per form; `cache.add("predict:claim:<user>:<token>")` decides the single runner;
duplicates wait for `predict:result:<user>:<token>` (TTL 15 min) or get a 202. With `CACHE_BACKEND=database` the
claim is a primary-key `INSERT` in the shared cache table, so it holds across gunicorn workers and instances
without Redis. Verified with two independent `DatabaseCache` instances and a concurrent live-server test.

## 11. Deadlines and the global socket timeout
`socket.setdefaulttimeout` is never called (verified by a concurrency test that checks the global value during 8
parallel investigations). Per-operation limits: DNS (outbound resolver), reverse DNS 2 s, HEAD 4 s, TLS 3 s, page
fetch 8 s total, Playwright launch 10 s, overall budget `NIKHIL_MAX_SECONDS` = 45 s. `SECONDARY_ANALYSIS_MAX_SECONDS`
from earlier drafts is not read; `NIKHIL_MAX_SECONDS` is the single setting.

## 12. External providers and private targets
Allowed only when the network collector validated a public destination, or — if network evidence is missing — for
a non-IP hostname with a recognised public suffix. Blocked: policy-BLOCKED targets, private/loopback/link-local IPs,
names without a public suffix (`localhost`, `intranet.corp`, `*.internal`), and AI when the webpage fetch was
BLOCKED. Local SQL history and the trusted-domain list still run; TI status becomes `SKIPPED_PRIVATE_TARGET` and the
investigation is marked incomplete (cannot be Benign).

## 13. MongoDB verification
* Atlas project "DBMS EL", Cluster0 had been **paused**, not deleted; after it was resumed the SRV and TXT records of
  the existing URI resolve through the system resolver, 8.8.8.8 and 1.1.1.1. No new connection string is required.
* A real connection still fails with `ServerSelectionTimeoutError`: TCP to port 27017 on all three cluster nodes times
  out. An outbound port test showed 27017 and 27018 blocked while 80, 443, 3306 and 8080 are open — **this network
  blocks MongoDB egress**. No Windows registry or network-configuration change is needed or was made.
* **Status: NOT VERIFIED LIVE.** To verify: run from a network that allows outbound 27017 (e.g. a mobile hotspot),
  and confirm the Atlas *Network Access* list contains that public IP (do not use 0.0.0.0/0).
* The application degrades safely: one connection attempt, exponential back-off, evidence kept as `CACHE_ONLY`
  (reported as non-durable), classification still persisted in MySQL.

## 14. MySQL migration verification
| Check | Database | Result |
|---|---|---|
| Migration graph | — | 0001–0013 linear, `makemigrations --check`: no changes |
| Upgrade 0011 → 0013 with legacy rows | scratch MySQL 8.0.44 DB (created and dropped) | rows preserved (1 domain, 1 URL, 3 scans, 3 predictions, 1 history row); domain `login` → `example.co.uk`/`co.uk`; unique `investigation_id`s; re-run idempotent |
| Fresh tenant bootstrap (`fast_bootstrap_user_database`) | scratch MySQL DB (dropped) | 31 migration records = on-disk set, latest `0013`; `pari_scan.investigation_id` present; subsequent `migrate`: nothing to apply |
| Upgrade on SQLite | isolated file | same results |

Local developer databases (read-only check): `maliciousbot_guest` and three `maliciousbot_user_*` databases are at
`0011`; none were modified. The Phase 1 middleware reconciles a tenant database on first access, so running the
integrated code against them **will apply 0012/0013** — back them up first (§23).

## 15. Deployment gate
* `render.yaml`: `autoDeploy: false`, `CACHE_BACKEND=database`, gunicorn `--workers 1 --threads 4 --timeout 120`,
  `NIKHIL_MAX_SECONDS=45`, `VISUAL_MAX_CONCURRENT=1`, `SECONDARY_ANALYSIS_WORKERS=8`, `ALLOW_BUILD_MIGRATIONS=false`.
* `build.sh` runs `manage.py migrate --check` for `default` and `guest_db`; with pending migrations and without
  `ALLOW_BUILD_MIGRATIONS=true` it prints `showmigrations` and fails the build, so the old release keeps serving.
* The Render dashboard is authoritative for auto-deploy and the tracked branch; it could not be inspected from here.

## 16. Test suites and results
| Suite | Command | Result |
|---|---|---|
| Phase 1 (`User/tests/`) | `python manage.py test User.tests --settings=MaliciousBot.settings_test` | 138 OK |
| Reliability + integration (`regression_tests/`) | `python manage.py test regression_tests --settings=MaliciousBot.settings_test` | 61 OK |
| Deployment (`User/test_deployment.py`) | `python manage.py test User.test_deployment` (default settings) | 78 OK; 1 excluded (`test_options_are_an_ssl_context_pyMySQL_accepts` connects to an external Aiven host) |
| `manage.py check`, `makemigrations --check`, `compileall`, `git diff --check` | — | clean |
| `tests_local/` (git-ignored, 15 offline files) | pytest | branch1 baseline 189 passed / 13 failed / 1 error; integrated after stale-test fixes 193 / 9 / 1. Remaining 9 need MySQL-only SQL (`GROUP_CONCAT … SEPARATOR`, `FIELD()`) or real `maliciousbot_user_*` databases; the error is `test_routing.py`, an import-time script |

`User.test_deployment` must be run with default settings; under `settings_test` 8 of its tests fail on unmodified
`branch1` as well (they assert production settings).

## 17. End-to-end scenario coverage
| Scenario | Covered by |
|---|---|
| Confident prediction | `test_confident_prediction`, `test_confident_flow` |
| Uncertain → investigation, Mongo down | `test_uncertain_prediction_with_mongodb_unavailable` |
| Phishing / malware / defacement evidence classification | `test_final_classifier_rules_unchanged`, `test_malicious_result_with_partial_evidence_is_kept`, `test_sql_history_reaches_final_classifier` |
| Timeout never yields Benign | `test_uncertain_timeout_does_not_return_benign` |
| MySQL transaction failure | `test_failure_rolls_back_everything_and_marks_failed`, `test_prediction_failure_marks_error_without_partial_rows` |
| Model unavailable | `test_ml_unavailable_reports_truthfully`, `test_ml_engine_unavailable_is_reported_truthfully_and_replayed` |
| Screenshot ownership | `test_owner_can_fetch_screenshot`, `test_other_user_cannot_fetch_screenshot_even_with_same_scan_id` |
| Analyst review | `test_analyst_finalizes_needs_review_decision`, `test_authoritative_decision_locked_without_override_permission` |
| Admin dashboard | `test_superuser_sees_rows_from_all_tenants`, `test_non_admin_redirected` |
| SSRF / private targets | `test_outbound_security` (31), privacy tests |
No real malicious website was contacted; all page fetches use a local fixture server or mocks.

## 18. Performance
Local fixture benchmark (TI/AI/screenshot mocked, Mongo faked, TLS stub 0.5 s, PTR stub 1.0 s; no packets to real
hosts), same script on `branch1` and the integrated code:

| Measure | branch1 | integrated |
|---|---|---|
| Django setup | 3.57 s | 3.36 s |
| PRIMARY ANALYSIS training (400 URLs) | 0.79 s | 0.86 s |
| Feature extraction | ~1 ms | ~0.6 ms |
| Inference (median) | 13 ms | 20 ms |
| SECONDARY DEEP ANALYSIS, normal page (median) | 1.54 s | **1.01 s** |
| Drip-fed page | 45.0 s | **8.0 s** |
| 4 concurrent, wall | 2.56 s | **2.05 s** |
| MongoDB unreachable, 5 inits | 4.0 s | 4.0 s |

PRIMARY ANALYSIS timings are single runs on a shared developer machine and vary between runs (an earlier run gave
3.8 ms vs 4.5 ms inference); they show no meaningful regression, since that code is unchanged. Earlier real-network
measurements (before this integration): normal 12.9–15.1 s → ~9–10.5 s, slow page 70.7 s → 13.2 s — not comparable
with the fixture numbers. One earlier benchmark run in this work, before the stubs were added, sent a TLS handshake
and a PTR query to 93.184.216.34 (IANA example.com); that run's figures are not used.

## 19. Terminology
User-facing text and documentation prose use PRIMARY ANALYSIS and SECONDARY DEEP ANALYSIS. Identifiers are kept:
tables `pari_*`, MongoDB database `nikhil_db`, package `User/services/nikhil/`, `NikhilService`, `PARI_*` env
variables, file names `NIKHIL.md`/`PARI.md`, branch names `parik`/`nikhil`.

## 20. Documentation updated
`README.md`, `MALICIOUSBOT_MASTER_CONTEXT.md` (§1.6), `docs/PHASE1_IMPLEMENTATION.md` (§15), `docs/ARCHITECTURE.md`
(§ reliability), `docs/DATABASE.md` (§ forensic status, cache table, migration verification), `docs/NIKHIL.md`
(§ deadlines and provider privacy), `docs/RENDER_AIVEN_DEPLOYMENT.md`, `docs/VERIFICATION.md` (terminology),
new `docs/INVESTIGATION_RELIABILITY_REPORT.md` and this report. Academic Word/PowerPoint files and diagrams were not touched.

## 21. Local repository state
* `tests_local/` (git-ignored, DBMS copy only) — four stale tests updated to pass an explicit `tenant_id='guest'`:
  `test_nikhil_complete.py::test_fallback_cache`, `::test_no_api_keys_in_mongodb_storage` (now asserts redaction and
  cross-tenant isolation), `test_phase4_evidence_summary.py::test_09`, `test_phase5_ai_evidence.py::test_09b`
  (no longer closes the shared Mongo client). Originals are kept next to them as `*.pre-integration.bak`.
* Working-tree switches of the two local copies are described in the final report; untracked `CODEBASE_ANALYSIS.md`
  in the AIML copy is preserved.

## 22. Security review of the integration
No security control was weakened: the SSRF policy stays active in every test (fixtures reach a local server through
an injected resolver/transport); TLS verification is never disabled; no secrets in code, `render.yaml` or tests;
logs carry no user names, e-mails or URLs; external-provider calls fail closed; build-time migrations are gated.

## 23. Blockers and required actions
1. **MongoDB live reliability** — a later live investigation stored and directly read back scan 1133, while scan 1134 timed out during server selection and remained `CACHE_ONLY`. Verify Atlas/network stability before claiming every scan is durable; see `docs/INVESTIGATION_RELIABILITY_REPORT.md` §7.
2. **Production migrations 0012/0013** — take a backup of the Aiven databases, then deploy once with
   `ALLOW_BUILD_MIGRATIONS=true` (or run `migrate` manually), then set it back to `false`.
3. **Render dashboard** — confirm auto-deploy is off and the tracked branch; confirm GitHub branch protection.
4. **Local MySQL** — the developer databases are at 0011; back them up (`mysqldump`) before running the integrated
   code locally, because tenant databases are migrated on first access.
5. A stale Windows DNS entry (172.16.2.34/35) was observed earlier; it was left unchanged (user decision).

## 24. Rollback
All branch moves are fast-forwards; the previous tips are preserved as `backup/*` refs and the `phase1-complete`
tag. Code rollback: redeploy `31e07ed` (Phase 1) or `bfbe4ac`. Schema: 0012/0013 are additive; 0013 has no reverse
operation — restore from backup for a full revert (see `docs/PHASE1_IMPLEMENTATION.md` §13).

## 25. Reproduction commands
```bash
python manage.py test User.tests regression_tests --settings=MaliciousBot.settings_test   # 202 tests
python manage.py test User.test_deployment                                                # default settings
python manage.py check && python manage.py makemigrations --check --dry-run
```

## 26. Final stabilization addendum (2026-12-03)
* Local MySQL: two verified backup sets; migrations 0012–0014 applied per database (core, guest, users 5/82/83);
  no rows lost.
* Additional fixes: isolated test settings no longer re-read the real `.env`; Primary Analysis training independent
  of the working directory; Secure cookies in production even with `DEBUG`; `NOT_CONFIGURED` forensic status is now
  a valid stored value (migration 0014) — before this fix such scans stayed `PENDING`.
* Tests: 140 + 62 (isolated), 78 deployment, 296 `tests_local` on scratch MySQL (earlier 9 failures + 1 error
  resolved), browser end-to-end 2/2.
* MongoDB root cause re-verified: the current network blocks TCP 27017 (an unrelated test host on 27017 also times
  out; 443/8080 open). DNS, configuration and code are correct.
See `docs/FINAL_PROJECT_VERIFICATION_REPORT.md` for the final stabilization (2026-12-03).

## 27. Final classification accuracy investigation (2026-12-03)
* URLhaus exact lookup for `https://example.com/` returned `no_results`; host lookup listed a different, offline path (`/test_drop_check`, record 3949568). The exact-versus-host distinction and raw provenance are documented in `docs/INVESTIGATION_RELIABILITY_REPORT.md` §7.
* Final regression/deployment safeguard suite: 225 tests passed. Representative safe scans 1133 (`example.com`) and 1134 (`example.org`) both ended `Unknown`; 1133 was confirmed stored in both MySQL and MongoDB, while 1134 was MySQL-persisted and Mongo `CACHE_ONLY` after a server-selection timeout.
* No production deployment was performed. Current branch synchronization and commit details are recorded in the final delivery summary.
