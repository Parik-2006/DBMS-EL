# Investigation Reliability Report

Branch of origin: `fix/investigation-reliability` (commit `24e9871`), integrated into Phase 1 by
`integration/maliciousbot-complete` (merge `62f2785` and follow-ups). This document describes what was wrong,
what changed, and how each change is verified. Terminology: **PRIMARY ANALYSIS** is the Random Forest URL
classifier; **SECONDARY DEEP ANALYSIS** is the evidence-collecting investigation that runs when the primary
confidence is below the threshold. Code identifiers (`NikhilService`, `pari_*` tables, `nikhil_db`) are unchanged.

## 1. Problems observed

| # | Symptom | Root cause |
|---|---|---|
| 1 | One URL submission produced two or more scans | Double-click / browser resubmission / refresh after POST; no idempotency |
| 2 | Investigations took 13–15 s normally and up to ~70 s on slow pages | Collectors ran mostly serially; the page-body read had no total deadline (a server dripping bytes reset the per-read timeout) |
| 3 | Unrelated requests (including the dev server) intermittently hit 3 s socket timeouts | `socket.setdefaulttimeout()` was set and restored around DNS lookups; it is process-global and races between threads |
| 4 | Every scan waited ~30 s when MongoDB Atlas was unreachable | A new `MongoClient` per scan, each waiting for server selection |
| 5 | "Benign" could be returned when most evidence was missing | Missing/timed-out collectors were treated as neutral |
| 6 | The UI said "stored" when evidence only reached the in-process cache | No distinction between durable storage and the local fallback cache |
| 7 | Logs contained user names, e-mails and URLs | Free-form log messages |

## 2. Changes

### 2.1 Duplicate-submission idempotency (cross-worker)
* The form carries a one-time `submission_token` (UUID). `predict()` claims `predict:claim:<user>:<token>` with
  `cache.add()`; only the first request runs the analysis, the others wait for the stored result
  (`predict:result:<user>:<token>`) and render it. If the wait exceeds the budget a 202 "still processing"
  page is returned; a second scan is never started.
* With `CACHE_BACKEND=database` (set in `render.yaml`) the claim is an `INSERT` on the cache table primary key, so it
  is atomic across gunicorn workers and instances; no Redis or paid service is needed. Verified by
  `CrossWorkerIdempotencyTests` (two independent `DatabaseCache` instances; duplicate POST → one `Scan`).
* A rate-limited attempt releases its claim; a new token is an intentional rescan.

### 2.2 Deadlines instead of a global socket timeout
* No `socket.setdefaulttimeout()` anywhere. DNS resolution is bounded per call (outbound resolver with its own
  deadline; `dns_timeout` reason); reverse DNS is bounded by `REVERSE_DNS_TIMEOUT` (2 s) in a worker thread and now
  overlaps the HEAD request and TLS inspection.
* `safe_request` reads the body with `read1()` against a **total** deadline (`total_timeout`); a drip-fed page is cut
  off (`timed_out=True`, status `TIMEOUT`, partial HTML still parsed).
* Playwright launch has a 10 s timeout; concurrent screenshots are limited by `VISUAL_MAX_CONCURRENT` (default 1,
  8 s queue wait).
* Collectors run on a process-wide bounded pool (`SECONDARY_ANALYSIS_WORKERS`, default 8) with per-collector limits
  measured from submission, inside the overall budget `NIKHIL_MAX_SECONDS` (45 s). `contextvars` carry the tenant
  database context into worker threads.

### 2.3 MongoDB connection reuse and back-off
* One shared `MongoClient` per URI; 4 s server-selection / 4 s connect / 5 s socket timeouts (env-configurable);
  TLS verification always on (certifi CA bundle).
* After a failure the cluster is marked unreachable and retried with exponential back-off (30 s → 300 s) instead of
  per scan. `connection_status()` exposes the state without secrets.
* `forensic_status` is reported per scan: `STORED` (durable in MongoDB), `CACHE_ONLY` (bounded tenant-scoped
  in-process cache, **not** durable), `NOT_CONFIGURED`, `FAILED`. The classification is persisted in MySQL
  independently, and the UI states both separately ("Primary Analysis prediction was preserved").

### 2.4 Completeness guard
* Each collector's status is recorded with its timing. `TIMEOUT`, `FAILED`, `ERROR`, `BLOCKED`,
  `SKIPPED_PRIVATE_TARGET`, or a required-but-failed AI step make the investigation **incomplete**, with reasons.
* An incomplete investigation never returns **Benign**: it becomes **Unknown (needs review)**. A malicious verdict
  supported by the evidence that did arrive is kept.

### 2.5 Privacy of evidence sent to external providers (fail closed)
* URLs/evidence go to ThreatFox, URLhaus, AbuseIPDB, Gemini or OpenRouter only if the network collector validated a
  public destination, or — when network evidence is unavailable — the host is a non-IP name with a recognised public
  suffix. `localhost`, `intranet.corp`, private IP literals and policy-blocked targets are never sent. A webpage
  fetch blocked by policy (e.g. redirect into a private network) also keeps evidence away from AI.

### 2.6 Logging
* Prediction, registration and login logs carry no user name, e-mail or URL (scan ids and statuses only).

## 3. Verification

| Area | Tests (all in `regression_tests/`) |
|---|---|
| Idempotency | `test_duplicate_submission_creates_one_scan`, `test_in_flight_duplicate_waits_for_original_result`, `test_simultaneous_duplicate_posts` (live server, concurrent), `test_database_cache_add_is_atomic_across_independent_cache_instances`, `test_duplicate_post_with_shared_database_cache_creates_one_scan`, `test_rate_limited_attempt_releases_its_token`, `test_intentional_rescan_creates_a_new_scan` |
| Deadlines | `test_slow_drip_response_is_cut_off_by_total_deadline`, `test_dns_is_bounded_without_touching_global_socket_timeout`, `test_concurrent_investigations_never_change_global_socket_timeout`, `test_overall_budget_is_enforced`, `test_collector_limit_counts_from_submission_not_from_wait`, `test_reverse_dns_overlaps_head_and_tls_and_is_bounded` |
| MongoDB | `test_unreachable_cluster_is_attempted_once_then_backed_off`, `test_retry_after_backoff_window_and_exponential_growth`, `test_successful_client_is_shared`, `test_tls_verification_is_never_disabled_and_timeouts_bounded`, `test_cache_only_is_not_reported_as_stored` |
| Completeness | `test_benign_with_timed_out_collector_becomes_needs_review`, `test_benign_with_external_services_unavailable_becomes_needs_review`, `test_complete_benign_is_kept`, `test_malicious_result_with_partial_evidence_is_kept`, `test_uncertain_timeout_does_not_return_benign` |
| Privacy | `test_private_target_is_never_sent_to_external_providers`, `test_network_failure_on_internal_host_fails_closed`, `test_blocked_webpage_keeps_evidence_from_ai`, `test_threat_intel_service_skips_external_providers_for_private_target` |
| Logging | `test_prediction_logs_contain_no_user_or_url`, `test_registration_and_login_logs_contain_no_username_or_email` |
| Deployment | `regression_tests/test_deployment_config.py` (gunicorn timeout > budget + wait, shared cache, no auto-deploy, migration gate, no secrets) |

Run: `python manage.py test User.tests regression_tests --settings=MaliciousBot.settings_test` (202 tests, OK).

## 4. Performance (local fixture benchmark — not production numbers)

Measured with a local HTTP fixture server; threat intelligence, AI and screenshots mocked; MongoDB faked; TLS
inspection stubbed at 0.5 s and reverse DNS at 1.0 s (no packets to real hosts). Same script on `branch1` and on the
integrated code:

| Measure | branch1 | integrated |
|---|---|---|
| SECONDARY DEEP ANALYSIS, normal page (median of 5) | 1.54 s | **1.01 s** |
| Drip-fed page (1 byte every 0.5 s) | 45.0 s (hit overall budget) | **8.0 s** (page deadline, status TIMEOUT) |
| 4 concurrent investigations, wall time | 2.56 s | **2.05 s** (screenshots capped at 1) |
| MongoDB unreachable, 5 repository initialisations | 4.0 s | 4.0 s (one attempt, then back-off) |

Earlier measurements taken with real external services on the developer machine (before the Phase 1 merge):
normal 12.9–15.1 s → ~9–10.5 s; slow page 70.7 s → 13.2 s. These depend on provider latency and are not
comparable with the fixture numbers above.

## 5. Limitations
* The investigation still runs synchronously inside the request (bounded by `NIKHIL_MAX_SECONDS`; gunicorn
  `--timeout 120`). A background queue is future work.
* `CACHE_ONLY` evidence is lost on process restart; it is reported as non-durable for that reason.
* Live MongoDB Atlas was **not** verified from the development network: outbound TCP 27017 is blocked there
  (see `docs/COMPLETE_INTEGRATION_REPORT.md` §13).

## 6. Addendum (2026-12-03)
* `NOT_CONFIGURED` was reported by the repository but was not a valid `Scan.forensic_status` choice, so scans run
  without MongoDB stayed `PENDING`. Fixed with migration 0014 and a regression test.
* MongoDB on the development network: TCP 27017 is blocked by the network (verified against an unrelated host);
  evidence is kept as `CACHE_ONLY` and reported as non-durable.
See `docs/FINAL_PROJECT_VERIFICATION_REPORT.md` for the final stabilization (2026-12-03).
