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

Run when this report was first written: `python manage.py test User.tests regression_tests --settings=MaliciousBot.settings_test` (202 tests, OK). The current final run is recorded in §7.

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
* MongoDB availability was intermittent in the latest live checks: one scan was stored and read back from MongoDB,
  while a subsequent scan timed out during server selection and remained `CACHE_ONLY` (§7). This supersedes the
  earlier development-network-only observation below.

## 6. Addendum (2026-12-03)
* `NOT_CONFIGURED` was reported by the repository but was not a valid `Scan.forensic_status` choice, so scans run
  without MongoDB stayed `PENDING`. Fixed with migration 0014 and a regression test.
* MongoDB on the development network: TCP 27017 is blocked by the network (verified against an unrelated host);
  that was the result at the time of this addendum; see §7 for later successful and timed-out live attempts.
See `docs/FINAL_PROJECT_VERIFICATION_REPORT.md` for the final stabilization (2026-12-03).

## 7. Final classification accuracy investigation (2026-12-03)

### URLhaus false positive and provenance

The live URLhaus `/v1/url/` response for `https://example.com/` was exactly `{"query_status":"no_results"}`.
The separate `/v1/host/` response was `query_status:"ok"`, `host:"example.com"`, `url_count:"6"`; its returned
record included ID `3949568`, URL `http://example.com/test_drop_check`, status `offline`, threat
`malware_download`, date `2026-10-13 14:15:06 UTC`, and reference
`https://urlhaus.abuse.ch/url/3949568/`. The path is not `/`, so the host aggregate did not identify the submitted
URL. The earlier service replaced a negative exact-URL response with the positive host aggregate, treated that
aggregate as an exact URL match, and defaulted a missing status to `active`; that combination incorrectly emitted a
critical URLhaus malware indicator. URLhaus documents `/url/` as a URL lookup and `/host/` as a host lookup that
returns URL records associated with the host ([API documentation](https://urlhaus-api.abuse.ch/)).

The provider now retains the exact and host query responses separately, compares the returned URL scheme, host,
path, and query before setting `url_match_exact`, and retains the returned URL status and record reference. A host
aggregate with no matching listed URL is explicitly host-scoped, names the listed paths/statuses, and cannot set
`known_malware_url`. Exact URLhaus matches retain the strong Malware contribution (+3.5); host-only association is
limited to a weak contextual contribution (+1.0 in the Threat Intelligence family), so it cannot classify a scan
by itself. Missing or contradictory provenance is not promoted to an exact match.

### False-positive checks and labelled fixtures

Historical SQL malicious-domain counts and historical indicator rows remain visible as context but do not add
classification scores, current indicators, or corroboration families. Shared/co-hosted IP history is not treated as
evidence about the submitted URL. Indicator prefixes are canonicalized and duplicate identities are persisted once.
AI output remains supporting interpretation and does not change class scores or create an evidence family.

Controlled fixtures classified corroborated Benign, Phishing, and Malware examples to their respective labels. A
Defacement text signal with a high-confidence `LIKELY_DEFACEMENT` AI interpretation and only one current family
remained `Unknown`. An isolated high AbuseIPDB score, historical records, or AI interpretation likewise did not
force a verdict. The 75% Random Forest threshold and model were unchanged. The seven evidence breakdowns are
URL legitimacy, webpage, network, visual, threat intelligence, prompt injection, and AI. Prompt-injection
`UNAVAILABLE`/`NOT_CHECKED` is not reported as a clean check, and incomplete collection does not produce Benign.

Representative live safe targets `https://example.com/` (scan 1133) and `https://example.org/` (scan 1134) both
finished as `Unknown`; they were not forced to Benign based on sparse or inconclusive external evidence. Scan 1133
preserved the initial Random Forest prediction and its `0.75` threshold, completed all seven MySQL evidence-family
summaries, and stored its final `Unknown` decision in MySQL. Its forensic status was `STORED`; a direct MongoDB
collection read confirmed the document and the Mongo reference matched the MySQL result. The scan's AI gatekeeper
did not require a model call (`ai_called=false`). Scan 1134 also completed in MySQL with seven evidence-family
summaries and `Unknown`, but a MongoDB server-selection timeout left it `CACHE_ONLY`; no durable Mongo document
was confirmed for that scan. No existing records were deleted.

The separate free-only AI failover check deliberately returned `INVALID_RESPONSE` from a mocked first Gemini
attempt, then made a live request through the configured OpenRouter free model; the second provider succeeded.
Both attempts were within the two-provider limit, with no paid provider enabled or called. The standard `mongodb`
URI scheme and free-only configuration were preserved; secrets are not recorded here.

### Final verification and remaining issue

The final official regression and deployment-safeguard command
`manage.py test User.tests regression_tests --settings=MaliciousBot.settings_test` passed all 225 tests (system
check clean). The focused accuracy, persistence, and threat-intelligence run passed 72 tests; the supplemental
Nikhil suite passed 62 tests. The deployment tests verify the migration gate, disabled automatic deploy, and
absence of secrets in deployment configuration. No production deployment was performed.

The remaining live issue is intermittent MongoDB Atlas server selection from this environment: scan 1133 proved
write/read persistence, while scan 1134 timed out and remained cache-only. Recheck Atlas/network stability before
claiming reliable persistence for every scan. The URLhaus `example.com` host record itself is a real, offline,
different-path record; it is retained as host context and is no longer an exact-URL malware finding.
