# MaliciousBot — Functional Reliability Restoration: Root Cause and Verification Report

Date: 2026-12-03 · Base commit: `17e2748` · Scope: `diploma-project` only (AIML folder untouched)

This report covers the ten tasks of the functional reliability restoration. Every claim below is
backed by either a live run (real websites, real MySQL tenant databases, the real MongoDB Atlas
collection, real Gemini/OpenRouter/ThreatFox/URLhaus/AbuseIPDB) or a test that is named. Fixture
and fault-injection runs are labelled as such everywhere. Nothing was deployed to production.

---

## 0. Summary

| Area | Before | After (verified) |
|---|---|---|
| Scheme-less input (`www.rvce.edu.in`) | normalized to `http://`; port 80 filtered → 21 s timeout | HTTPS tried first, HTTP only on connect-level failure; 1.1 s, honest `ACCESS_DENIED (HTTP 403)` |
| WAF tarpit | spoofed Chrome UA from a Python TLS stack was tarpitted 10 s+ | honest scanner UA; site answers immediately (403 or 200) |
| Failure reporting | every fetch problem looked like "timeout" or "SSL error" | 12 distinct categories (NXDOMAIN, unreachable, refused, certificate invalid, TLS handshake, response timeout, blocked by site, HTTP error, policy, redirects, application error) |
| Visual analysis | `ERR_FAILED`, overran its 20 s slot (github.com 17.4 s UNAVAILABLE) | sub-resource budget, honest errors; github.com 6.7 s SUCCESS; 15/15 reachable HTML targets screenshotted, served to the owner only (other tenant: 404) |
| Prompt injection | `NOT_DETECTED` when 0 characters were inspected | `NOT_CHECKED` / `UNAVAILABLE`; metadata now inspected; `inspected_sources`, `inspected_chars` recorded |
| URLhaus in scans 124–126 | `ERROR` | root cause: scheme-less queries return `invalid_url`; now both schemes queried, `NO_MATCH` with provenance |
| AbuseIPDB | unavailable shown as "0 % abuse" | "Not verified (STATUS)" unless the lookup answered |
| Gatekeeper vs. final classifier | AI skipped as "sufficient" while the final result was Unknown (scans 124/125) | gatekeeper evaluates the same deterministic decision + incomplete guard; AI never skipped for a final Unknown |
| URL phishing features | none beyond keywords | registrable domain, brand-in-subdomain, look-alike, TLD-in-subdomain, depth, random labels, host login keywords; URL-only evidence capped (never classifies alone) |
| MongoDB outage | evidence kept in process memory only (lost on restart) | durable per-tenant outbox → `QUEUED`, idempotent replay into the original Atlas collection, `STORED` only after read-back |
| Random Forest | — | evaluated (report only): 1.5 % accuracy on 600 unseen real URLs; **no model or threshold change** (needs approval) |

Test status at the final code: unit/regression **272 OK**, deployment safeguards **79 OK**, isolated
`tests_local` **296 passed / 2 failed**, both also failing on the base commit.

---

## 1. Task 1 — Webpage collection timeouts

### Measurements (curl vs. Python vs. the application path)

| Target | curl | plain Python (`requests`, browser UA) | app before | Root cause |
|---|---|---|---|---|
| `www.rvce.edu.in` (scans 124/125, entered scheme-less) | `http://` 21 s timeout; `https://` 200 in 0.5 s | `http://` timeout; `https://` + Chrome UA 10 s+ stall | normalized to `http://` → TIMEOUT | (1) port 80 filtered while scheme was assumed `http`; (2) the WAF tarpits a Chrome User-Agent coming from a non-browser TLS fingerprint, but answers an honest client immediately (403) |
| `www.pashminaonline.com` (118/119) | connect timeout from every client | same | TIMEOUT | genuinely unreachable (no TCP on any address) |
| `www.garage-pirenne.be` (120/121) | browser UA: 302 → `ww17.` parking host whose TLS server sends `internal_error`; honest UA: 200 directly | same | "SSL error" | cloaking redirect to a parked domain for browser UAs; the failure was a TLS **handshake** alert on a later hop, not a certificate problem |
| `signin.eby.de.zukruygxctzmmqi.civpro.co.za` (126) | NXDOMAIN | NXDOMAIN | generic failure | domain does not exist |

A User-Agent matrix over 10 popular sites showed no regressions with the honest UA (and
amazon.in served a real 200 page instead of a 202 bot challenge).

### Changes
* `User/security/outbound.py`
  * `OutboundError` carries `history` and per-address `attempts`.
  * `classify_dns_error` distinguishes `nxdomain`, `no_address`, `temporary_failure` and `resolver_error`, including the Windows codes 11001/11004/11002.
  * `classify_tls_error` distinguishes `certificate_verify_failed`, `certificate_hostname_mismatch` and `handshake_failed:<alert>`.
  * On a connect-level failure, the next **validated** address of the other IP family is tried: `MAX_CONNECT_CANDIDATES = 2`.
  * Each candidate address is still SSRF-validated and DNS-pinned, and TLS is still verified against the hostname.
  * Redirect validation, the size caps and the time caps are unchanged.
* `User/services/nikhil/webpage_analyzer.py`
  * Scheme-less input tries `https://` first and falls back to `http://` only on connect-level failure. A certificate failure is evidence, never a reason to downgrade.
  * One bounded transient retry, for connection resets, HTTP 502/503/504, and a connect timeout when budget remains. Read timeouts are never retried.
  * `MAX_TOTAL_SECONDS = 12` against a collector limit of 15 s.
  * Every attempt is recorded in `fetch_attempts` and `failure_category`.
  * HTTP 401/403/407/429/451 → `ACCESS_DENIED`, other ≥ 400 → `HTTP_ERROR`. Neither is treated as a successful page.
* `network_analyzer.py` records `scheme_inferred`, the NXDOMAIN/no-address kind, and uses HTTPS for inferred schemes.

Timeouts were tuned from these measurements. Connect is 3 s: healthy sites connected in under 0.3 s, and one lost SYN cost exactly 3 s. Read is 5 s, the attempt cap 8 s and the total 12 s. The worst case for scheme-less input is https connect timeout → http connect timeout → one retry, about 9.5 s.

### Live evidence (§10 table)
* L07 (`www.rvce.edu.in`): 1.1 s, `ACCESS_DENIED / BLOCKED_BY_SITE (HTTP 403)`.
* L10: two attempts → `UNREACHABLE`.
* L11/L12: 0.06–0.3 s → `NONEXISTENT_DOMAIN`.
* L13/L14: `TLS_CERTIFICATE_INVALID`.
* L15: certificate hostname mismatch.
* L16: `RESPONSE_TIMEOUT` (httpbin 10 s delay).
* L18: HTTP 503 retried once, then `HTTP_ERROR`.

wrong.host.badssl.com was flaky from this network: one run showed a 3 s connect timeout while curl connected in 0.27 s. That measurement motivated the single connect-timeout retry; the rerun gave the correct hostname mismatch.

---

## 2. Task 2 — Visual analysis

**Root causes**
1. Playwright's sync API runs the route handler on one thread. Every intercepted sub-resource was fetched serially through `safe_request`, so a JS-heavy page (github.com: about 90 requests) consumed the whole 20 s orchestrator slot.
2. The bare `net::ERR_FAILED` came from Playwright when the *main document* fetch inside the handler failed. The real reason (timeout, TLS, DNS) was discarded.

**Changes** (`visual_analyzer.py`, `orchestration_service.py`)
* A 5 s sub-resource budget with a 3 s per-request timeout and at most 15 images. Fonts and `other` are blocked; everything else after the budget is aborted.
* The main document's failure reason is recorded and reported, e.g. "main document fetch failed (tls_error: certificate_verify_failed)".
* A partial screenshot is taken when the document arrived but navigation timed out.
* The orchestrator passes the remaining slot minus a 2 s margin as a deadline.
* The scanner UA and the HTTPS-first candidate URLs are used here as well.
* Timings and request counts are recorded in `visual_metadata`.

**Verified live**
* Every reachable HTML target was screenshotted in 1.4–6.7 s: github.com 6.7 s, bbc.com 6.7 s, amazon.in 6.4 s.
* L07 captured rvce's 403 page.
* Each screenshot was persisted under `media/screenshots/<tenant storage key>/<investigation id>.png` and fetched through `/media/screenshots/<id>.png`. The owner received 200 with PNG bytes; a second tenant received **404** in every case.
* Unreachable, nonexistent and invalid-certificate targets give `UNAVAILABLE` with the precise reason. No screenshot is fabricated.

---

## 3. Task 3 — Prompt injection

* `NOT_DETECTED` is now returned only when text was actually inspected.
* If the page was fetched but 0 characters were available, the status is `NOT_CHECKED` (L17: binary body).
* A failed fetch gives `UNAVAILABLE`, and the explanation says when only partial content was inspected.
* Additional sources are inspected: meta description, keywords, `og:*` and `twitter:*`.
* `inspected_sources` and `inspected_chars` are recorded. Live: wikipedia 5414 characters, github 6712.
* Fixtures are in `User/tests/test_functional_reliability.py::PromptInjectionCoverageTests`:
  * Positive: injection hidden in a meta description is detected, with source `meta:description`.
  * Negative: a clean bakery page gives `NOT_DETECTED`.
  * Empty page: `NOT_CHECKED`.
  * Failed fetch: `UNAVAILABLE`.

---

## 4. Task 4 — Threat intelligence

**URLhaus ERROR, scans 124–126.** The exact-URL lookup sent the user's scheme-less input (`www.rvce.edu.in`). URLhaus answers `query_status: invalid_url` for that, and it was mapped to `ERROR`.

**Fix:**
* Scheme-less input is queried as both `http://…` and `https://…`.
* Each variant's status is recorded in `exact_url_query.query_variants`.
* `invalid_url` gets an explicit message, and an empty path equals `/` for exact matching.
* A latent bug where two unparseable URLs matched as `None == None` is fixed.

All three providers were verified live:
* ThreatFox, URLhaus and AbuseIPDB each took about 0.6–1.1 s per call; the whole TI stage took 2.4–5.3 s.
* Across 23 live investigations there were no provider errors.

**Retries and rate limits:** the new `provider_http.py` handles these.
* One retry on connection errors and 502/503/504.
* On 429, it retries only when `Retry-After` is 2 s or less.
* Timeouts are never retried.
* A shared 16 s investigation deadline makes late calls fail fast instead of overrunning.
* Every attempt is logged in `provider_attempts`.

**Free-only policy:** all three providers use their free tiers; no paid service was added.

**Partial availability:** fault injection F01 timed out URLhaus. TI became `PARTIAL`, the investigation was marked incomplete ("threat intelligence: PARTIAL (URLhaus TIMEOUT)"), the gatekeeper required AI, and the final result was Unknown, never Benign.

**AbuseIPDB display:** `_abuseipdb_badge` and the template show "Not verified (STATUS)" unless the lookup answered `SUCCESS` or `NO_MATCH`, and `abuseipdb_score` is stored as `NULL` otherwise. For NXDOMAIN targets (L11/L12) AbuseIPDB is `NOT_RUN` and is shown as such, not as 0 %.

**Known behaviour, recommendation only:** URLhaus *host* records for shared hosting (example.com, github.com, httpbin.org) are reported with `query_scope: host`, `url_match_exact: false` and a +1.0 Malware contribution. The exact URL is always `NO_MATCH`. These never decide a classification on their own: example.com and httpbin remained Unknown, github.com Benign. Down-weighting host matches on hosts with many unrelated records would be a sensible follow-up.

---

## 5. Task 5 — AI gatekeeper consistency

**Root cause (scans 124/125).** The gatekeeper had early exits ("≥ 2 strong indicators", "clean page + valid SSL") that declared the evidence sufficient. The final pipeline then marked the investigation incomplete and returned Unknown. AI was skipped exactly when it was needed.

**Fix**
* `AIGatekeeper.deterministic_preview()` runs the *same* decision path as the final result: `FinalClassifier.classify`, then `FallbackOrchestrator.assess_completeness`, then `NikhilService._apply_incomplete_guard`.
* AI is skipped only when that preview is a corroborated, complete, non-Unknown decision (`deterministic_sufficient`).
* A new trigger `INCOMPLETE_EVIDENCE` was added.
* An AI failure blocks completeness only when AI was actually needed.
* Gemini → OpenRouter failover is unchanged.
* The AI output is recorded as an assessment. It is not an evidence family, does not add to scores, and cannot introduce indicators.

**Verified**
* The test `test_gatekeeper_never_skips_ai_for_a_final_unknown` iterates every labelled fixture × 3 initial predictions.
* Live:
  * every final Unknown with an AI decision had AI required, and it was called;
  * corroborated Benign cases (L01, L03–L06, L08, L09, L19) and X01/X02 skipped AI correctly;
  * Gemini answered in 1.8–8.2 s when healthy.

**Observed provider instability (external, documented).**
* Gemini intermittently returned a generic error after 7–10 s.
* The free OpenRouter model then returned an invalid response after about 20 s, exceeding the 30 s AI slot.
* Affected scans: L02 (`UNAVAILABLE`, 22.5 s, both providers tried) and L17, L18, X03 (`TIMEOUT`).
* In all of them the investigation was marked incomplete ("ai analysis: TIMEOUT"). Failover itself worked.
* When the orchestrator's 30 s limit fires first, the stored record shows `attempts=0` even though both providers were tried. That is a reporting gap, recommended as a follow-up.

---

## 6. Task 6 — URL-based phishing features

`trusted_domains.py` now derives:
* `registered_domain`
* `subdomain`, with suffix-aware depth
* `excessive_subdomain_depth`
* `brand_in_subdomain`, `brand_in_registered_label`
* `brand_lookalike`: one edit from a brand, e.g. `eby~ebay`
* `brand_impersonation`
* `tld_in_subdomain`: `paypal.com.secure-login.xyz`
* `host_login_keywords`
* `random_labels`: entropy and consonant-run heuristics

Brand-owned and trusted domains are exempt. `mail.google.com`, `accounts.google.com`, `www.ebay.de`, `docs.github.com` and `www.bbc.co.uk` all test clean.

**Scoring** (`final_classifier.py`)
* Impersonation +1.5.
* Structural signals +0.5 each, at most 2.
* A host login keyword counts +1.0 only together with another signal.
* All URL points per class are capped at `URL_FAMILY_CAP = 3.0`. This is below every single-family threshold, so URL structure can **never classify alone**.

Scan 126's URL (L11, live) gives Unknown with risk raised to 0.65 HIGH. The summary names the leaning family, and the indicator `URL:BRAND_IMPERSONATION` is recorded.

---

## 7. Task 7 — Random Forest evaluation (report only; nothing changed)

`python manage.py evaluate_rf_model` reproduces production training exactly: the same 10 features, the same CSV, the same 70/30 split with seed 42, and the same hyper-parameters. It runs on a private copy, so the served model, dataset and 0.75 threshold are untouched.

### Dataset quality
* `static/dataset/Phishing.csv`: 400 rows, 100 per class, 5 duplicate URLs. `malicious_phish.csv` has identical rows (only a BOM differs), so there is no local held-out set.
* **Scheme artifact.** The share of rows carrying `http(s)://` is: defacement 100 %, malware 88 %, phishing 31 %, benign 12 %. The feature `abnormal_url` is exactly "has a scheme" (verified on all 400 rows) and is the most important feature (0.249).
* `url_region` is constant ("Global"), so it carries no information. `secure_http` and `have_ip` have zero importance.

### Results

| Evaluation | Accuracy | Macro-F1 |
|---|---|---|
| Production split (120 test rows) | 0.733 | 0.731 |
| Stratified 5-fold CV | 0.733 | 0.732 |
| 5-fold CV grouped by registered domain (no domain in both train and test) | 0.688 | 0.688 |
| **600 unseen real URLs** (Tranco top-300 = benign, OpenPhish feed 300 = phishing; parsed only, never fetched) | **0.015** | 0.007 |

Production split per class, and the unseen-URL result:
* Benign P 0.96 / R 0.65.
* Defacement P 0.63 / R 0.80.
* Phishing P 0.63 / R 0.68.
* Malware P 0.76 / R 0.83.
* On the unseen set, all 300 benign domains were predicted **Phishing**, and 277 of 300 phishing URLs were predicted **Defacement**, because they carry a scheme.

Confusion matrix, production split (rows = true class, columns = predicted class):

| true \ pred | Benign | Defacement | Phishing | Malware |
|---|---|---|---|---|
| Benign | 24 | 3 | 8 | 2 |
| Defacement | 0 | 20 | 0 | 5 |
| Phishing | 1 | 7 | 19 | 1 |
| Malware | 0 | 2 | 3 | 25 |

### Leakage and generalization
* 3 test URLs also appear in training, and 24 test rows share a registered domain with training.
* Grouping by domain costs 4.5 accuracy points.
* Removing the two scheme features drops CV macro-F1 from 0.73 to 0.64. Much of the apparent skill is the scheme artifact.
* Scheme sensitivity on the same test URLs:
  * Stripped of the scheme, 54 % of predictions change and 89 of 120 become Benign.
  * Prefixed with `https://`, 0 are Benign and 78 become Defacement.
* Live examples: `github.com` → Phishing 0.69; `https://github.com/` → Defacement 0.43; `www.rvce.edu.in` → Phishing 0.675.

### Safety consequence (most important finding)
At the 0.75 threshold, 26.5 % of the unseen real URLs are classified "confidently", and **every one of those confident predictions is wrong**. Confident predictions skip Secondary Deep Analysis, so such a URL receives a wrong final verdict with no evidence check.

This happened live in the first X02 attempt: `https://example.com/files/flashplayer_update.exe` was predicted Defacement at 0.767, finalized as Defacement, and never investigated. In-distribution the threshold still helps: 0.857 accuracy on the 29 % of test rows that clear it.

### Recommendations (require your approval; nothing was changed)
1. Remove or neutralize the scheme artifact: canonicalize URLs before feature extraction, or drop `abnormal_url`, `secure_http` and `url_region`.
2. Retrain on a larger, scheme-balanced free dataset, for example:
   * the Kaggle *Malicious URLs dataset* (≈ 651 k rows; the source of this sample),
   * the ISCX-URL-2016 dataset (UNB, free for research),
   * the PhishTank / OpenPhish community feeds for phishing,
   * Tranco or the Cisco Umbrella top lists for benign,
   * URLhaus database dumps (free) for malware.
3. Evaluate with domain-grouped splits and an external hold-out.
4. Until then, consider routing *all* scans through Secondary Deep Analysis, or raising the threshold. Changing the threshold needs the comparative evaluation above and your approval.

---

## 8. Task 8 — Final classification

**Labelled fixture bundles**, in `LabelledClassificationTests` (offline, deterministic evidence): every case returns its expected class.
* Benign: trusted, and untrusted-clean.
* Phishing: form + text.
* Malware: exact URLhaus record + suspicious download.
* Defacement: defacement text + hidden content.
* Unknown: NXDOMAIN.

**Live, through the real `/predict` path**, covers all four classes and Unknown (§10):
* Benign ×8.
* Phishing: X01, fixture webpage, "Confirmed, 3 families".
* Malware: X02, fixture webpage + fixture exact URLhaus record, "Confirmed, 2 families".
* Defacement: X03, fixture webpage, "Probable, TEXT 4.0".
* Unknown ×12.

**No amplification**
* Historical SQL correlation and an AI verdict were added to a benign bundle; the class scores were identical (`test_historical_sql_and_ai_do_not_amplify`).
* URL evidence is capped (§6), and duplicate indicators within a family count once.

**Complete investigation vs. complete evidence**
* Every Unknown lists exactly what is missing, e.g. "webpage: ACCESS_DENIED (BLOCKED_BY_SITE; Website refused the request (HTTP 403))" or "threat intelligence: PARTIAL (URLhaus TIMEOUT)".
* An incomplete investigation can never conclude Benign.
* A malicious outcome that rests on positive evidence is kept. This is deliberate: an absence of evidence is only meaningful when the collectors ran.

**Design decision: TEXT and WEBPAGE stay separate families.** Both are derived from the same HTTP response, so they are *not* independent observations of the outside world. They are kept separate because they test different properties:
* WEBPAGE: structure, such as a password form posting cross-domain, hidden content or downloads.
* TEXT: social-engineering or defacement language.

Merging them would make Defacement reachable only through a single family, which is permanently "Probable" or Unknown. The caveat is stated explicitly here. A corroboration that consists *only* of TEXT + WEBPAGE rests on one fetch, and an attacker who controls that page controls both. X01 additionally had URL_LEGITIMACY, and X02 had TI. A stricter policy ("TEXT and WEBPAGE together count as one source unless another family agrees") is a one-line change in `FinalClassifier`. It is offered as a recommendation, not applied without your decision.

---

## 9. Task 9 — MongoDB outage recovery

**Before.** When Atlas was unreachable, evidence went into a per-process LRU cache (`CACHE_ONLY`). It was lost on restart, and `reconcile_scans` could only mark such scans `MISSING`.

**After**
* A new model `ForensicOutbox` (`pari_forensic_outbox`, migration `0015`) lives in each **tenant's own** database, one row per scan. It holds the full JSON payload, its `updated_at`, a SHA-256 hash and a status of PENDING, SYNCED, SUPERSEDED or FAILED.
* During an outage the scan is set to `forensic_status = QUEUED` and the page says "NOT STORED — QUEUED". It never says STORED.
* `forensic_outbox.enqueue` is atomic (`select_for_update` on the scan). It refuses a tenant that does not own the alias and never replaces a newer queued version.
* `forensic_outbox.sync_pending` and `MongoDBRepository.sync_document`:
  * re-validate the tenant and scan;
  * upsert on `(tenant_id, scan_id)` into the **original** collection;
  * do not overwrite a newer document (`SUPERSEDED`);
  * read the document back before marking it `SYNCED` / `STORED`;
  * fill the MySQL Mongo reference;
  * clear the payload.
* An outage during sync leaves the row PENDING. Replays happen automatically after the next durable store (up to 3 per scan) and through `python manage.py sync_forensic_outbox --all-tenants`. `reconcile_scans` replays the outbox first and never marks a queued scan `MISSING`.
* The MongoDB URI and `.env` were not touched. The outage was injected in-process only.

**Live drill** (`tests_local/_verification_tools/outage_drill.py`, real tenant `user_88`, real Atlas):

| Step | Observed |
|---|---|
| Investigation with Atlas unreachable (in-process fault injection) | HTTP 200, scan 28 COMPLETED, `forensic_status=QUEUED`, page shows QUEUED and not STORED, outbox row PENDING (81 KB) |
| Process cache cleared + clients reset (simulated restart) | — |
| `reconcile_scans --tenant user:88` (dry-run) | "1 queued forensic document(s) would be replayed"; MISSING=0; status still QUEUED |
| `sync_forensic_outbox --tenant user:88` | `stored: 1` |
| Second run | "0 queued" (idempotent) |
| Read-back from Atlas | document present, `tenant_id=user:88`, `scan_id=28`, `forensic_recovered_from_outbox=true`; MySQL reference = Atlas `_id`; scan `STORED`; outbox `SYNCED`, payload cleared |
| Same scan read as another tenant | not returned |

Unit coverage in `ForensicOutboxTests`:
* outage → deferred → restart → stored, read back and idempotent;
* a newer Mongo document is never overwritten;
* tenant isolation at enqueue and at sync;
* an older queued version never replaces a newer one;
* QUEUED is persisted.

**Migration `0015` was applied** to every local database: `maliciousbot_core`, `_guest`, `user_5`, `82`, `83` and `85`–`89`. It is additive only. Per-status scan counts were identical before and after, and a re-run of the migration was a no-op. **Production:** `build.sh`'s deployment gate refuses to deploy while core or guest have unapplied migrations, unless `ALLOW_BUILD_MIGRATIONS=true` is set after a backup. The build then runs `migrate` for `default` and `guest_db`. Tenant databases are migrated on first access by `User.db_manager.reconcile_user_database_migrations`. The new code therefore never runs against an unmigrated core or guest database.

If a tenant database is not yet migrated, three things happen until its first access migrates it:
* the outbox write fails safely and the scan is reported `CACHE_ONLY` (tested);
* deleting one of that tenant's scans fails, because Django's cascade collection queries the new `pari_forensic_outbox` table;
* nothing is silently lost.

---

## 10. Task 10 — Live verification (23 investigations + outage drill)

Method:
* The real `/predict` view, driven in-process by `tests_local/_verification_tools/live_verify.py`.
* Dedicated accounts `functional_verify_a` (tenant `user:88`) and `functional_verify_b` (`user:89`).
* The real local MySQL tenant databases, real Atlas and real providers.
* Per scan, the script reads back the MySQL rows, the Atlas document by `(tenant, scan)` and the screenshot over HTTP, for the owner and for the other tenant.

Labels:
* **live**: the real website and real providers.
* **fault-injection**: one provider forced to time out.
* **fixture-webpage**: the webpage collector returns analysis of a fixed HTML page. The network, visual and TI collectors still contacted the real `example.com`, so the screenshots in X01–X03 show example.com, not the fixture page.
* X02 additionally uses a **fixture** exact URLhaus record.
* No live malware or phishing URL was ever fetched.

Per-collector timings and full evidence are stored in each Atlas document (`collector_timings`). The raw result files (`live_results*.json`, `rf_eval.json`, `outage_drill.log`) are kept locally in `tests_local/_verification_tools/outputs_2026-12-03/`. They are git-ignored and not part of the commit.

| # | Target | Kind | Initial RF | Webpage | Visual (s) | TI TF/UH/AIP | PI | AI | Final | Forensic | Mongo read-back | Screenshot owner/other | Wall s |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| L01 | `https://www.wikipedia.org/` | live | Defacement 0.427 | SUCCESS | SUCCESS (5.92) | NO_MATCH/NO_MATCH/NO_MATCH | NOT_DETECTED | NOT_RUN | **Benign** 0.05 LOW | STORED | yes, ref matches MySQL | 200 (93307 B) / 404 | 9.37 |
| L02 | `https://example.com/` | live | Phishing 0.414 | SUCCESS | SUCCESS (1.38) | NO_MATCH/SUCCESS/NO_MATCH | NOT_DETECTED | UNAVAILABLE | **Unknown** 0.5 MEDIUM | STORED | yes, ref matches MySQL | 200 (9561 B) / 404 | 28.41 |
| L03 | `https://www.python.org/` | live | Defacement 0.442 | SUCCESS | SUCCESS (4.19) | NO_MATCH/NO_MATCH/NO_MATCH | NOT_DETECTED | NOT_RUN | **Benign** 0.11 LOW | STORED | yes, ref matches MySQL | 200 (106189 B) / 404 | 5.5 |
| L04 | `https://github.com/` | live | Defacement 0.433 | SUCCESS | SUCCESS (6.74) | NO_MATCH/SUCCESS/NO_MATCH | NOT_DETECTED | NOT_RUN | **Benign** 0.11 LOW | STORED | yes, ref matches MySQL | 200 (37055 B) / 404 | 7.11 |
| L05 | `https://www.bbc.com/` | live | Defacement 0.431 | SUCCESS | SUCCESS (6.7) | NO_MATCH/NO_MATCH/NO_MATCH | NOT_DETECTED | NOT_RUN | **Benign** 0.05 LOW | STORED | yes, ref matches MySQL | 200 (498636 B) / 404 | 7.11 |
| L06 | `www.instagram.com` | live | Phishing 0.717 | SUCCESS | SUCCESS (3.67) | NO_MATCH/NO_MATCH/NO_MATCH | NOT_DETECTED | NOT_RUN | **Benign** 0.11 LOW | STORED | yes, ref matches MySQL | 200 (12717 B) / 404 | 5.77 |
| L07 | `www.rvce.edu.in` | live | Phishing 0.675 | ACCESS_DENIED / BLOCKED_BY_SITE (HTTP 403) | SUCCESS (1.95) | NO_MATCH/NO_MATCH/NO_MATCH | UNAVAILABLE | SUCCESS (gemini) | **Unknown** 0.5 MEDIUM | STORED | yes, ref matches MySQL | 200 (7916 B) / 404 | 14.05 |
| L08 | `https://developer.mozilla.org/en-US/` | live | Defacement 0.605 | SUCCESS | SUCCESS (6.08) | NO_MATCH/NO_MATCH/NO_MATCH | NOT_DETECTED | NOT_RUN | **Benign** 0.11 LOW | STORED | yes, ref matches MySQL | 200 (83855 B) / 404 | 6.31 |
| L09 | `https://www.amazon.in/` | live | Defacement 0.433 | SUCCESS | SUCCESS (6.42) | NO_MATCH/NO_MATCH/NO_MATCH | NOT_DETECTED | NOT_RUN | **Benign** 0.11 LOW | STORED | yes, ref matches MySQL | 200 (792189 B) / 404 | 6.75 |
| L10 | `http://www.pashminaonline.com/pure-pashminas` | live | Defacement 0.653 | TIMEOUT / UNREACHABLE | UNAVAILABLE (4.11) | NO_MATCH/NO_MATCH/NO_MATCH | UNAVAILABLE | SUCCESS (gemini) | **Unknown** 0.5 MEDIUM | STORED | yes, ref matches MySQL | none | 17.03 |
| L11 | `signin.eby.de.zukruygxctzmmqi.civpro.co.za` | live | Benign 0.73 | FAILED / NONEXISTENT_DOMAIN | UNAVAILABLE (None) | NO_MATCH/NO_MATCH/NOT_RUN | UNAVAILABLE | SUCCESS (gemini) | **Unknown** 0.65 HIGH | STORED | yes, ref matches MySQL | none | 6.24 |
| L12 | `https://this-domain-does-not-exist-mbv-20261203.com/` | live | Defacement 0.544 | FAILED / NONEXISTENT_DOMAIN | UNAVAILABLE (None) | NO_MATCH/NO_MATCH/NOT_RUN | UNAVAILABLE | SUCCESS (gemini) | **Unknown** 0.5 MEDIUM | STORED | yes, ref matches MySQL | none | 5.05 |
| L13 | `https://expired.badssl.com/` | live | Defacement 0.409 | SSL_ERROR / TLS_CERTIFICATE_INVALID | UNAVAILABLE (1.84) | NO_MATCH/NO_MATCH/NO_MATCH | UNAVAILABLE | SUCCESS (gemini) | **Unknown** 0.5 MEDIUM | STORED | yes, ref matches MySQL | none | 11.34 |
| L14 | `https://self-signed.badssl.com/` | live | Defacement 0.475 | SSL_ERROR / TLS_CERTIFICATE_INVALID | UNAVAILABLE (2.73) | NO_MATCH/NO_MATCH/NO_MATCH | UNAVAILABLE | SUCCESS (gemini) | **Unknown** 0.5 MEDIUM | STORED | yes, ref matches MySQL | none | 9.92 |
| L15 | `https://wrong.host.badssl.com/` | live | Defacement 0.443 | SSL_ERROR / TLS_CERTIFICATE_INVALID | UNAVAILABLE (2.06) | NO_MATCH/NO_MATCH/NO_MATCH | UNAVAILABLE | SUCCESS (gemini) | **Unknown** 0.5 MEDIUM | STORED | yes, ref matches MySQL | none | 18.42 |
| L16 | `https://httpbin.org/delay/10` | live | Defacement 0.392 | TIMEOUT / RESPONSE_TIMEOUT | UNAVAILABLE (6.64) | NO_MATCH/SUCCESS/NO_MATCH | UNAVAILABLE | SUCCESS (gemini) | **Unknown** 0.5 MEDIUM | STORED | yes, ref matches MySQL | none | 12.25 |
| L17 | `https://httpbin.org/drip?duration=8&numbytes=20&delay=0&code` | live | Malware 0.592 | SKIPPED (HTTP 200) | UNAVAILABLE (6.97) | NO_MATCH/SUCCESS/NO_MATCH | NOT_CHECKED | TIMEOUT | **Unknown** 0.5 MEDIUM | STORED | yes, ref matches MySQL | none | 38.65 |
| L18 | `https://httpbin.org/status/503` | live | Phishing 0.411 | HTTP_ERROR / HTTP_ERROR (HTTP 503) | SUCCESS (1.97) | NO_MATCH/SUCCESS/NO_MATCH | UNAVAILABLE | TIMEOUT | **Unknown** 0.5 MEDIUM | STORED | yes, ref matches MySQL | 200 (4714 B) / 404 | 36.06 |
| L19 | `http://www.garage-pirenne.be/index.php?option=com_content&vi` | live | Defacement 0.526 | SUCCESS | SUCCESS (1.83) | NO_MATCH/NO_MATCH/NO_MATCH | NOT_DETECTED | NOT_RUN | **Benign** 0.11 LOW | STORED | yes, ref matches MySQL | 200 (15594 B) / 404 | 6.01 |
| F01 | `https://www.python.org/about/` | fault-injection | Defacement 0.452 | SUCCESS | SUCCESS (4.28) | NO_MATCH/TIMEOUT/NO_MATCH | NOT_DETECTED | SUCCESS (gemini) | **Unknown** 0.5 MEDIUM | STORED | yes, ref matches MySQL | 200 (259853 B) / 404 | 6.33 |
| X01 | `https://example.com/account/verify-login` | fixture-webpage | Defacement 0.585 | SUCCESS | SUCCESS (1.27) | NO_MATCH/SUCCESS/NO_MATCH | NOT_DETECTED | NOT_RUN | **Phishing** 0.95 CRITICAL | STORED | yes, ref matches MySQL | 200 (9561 B) / 404 | 4.85 |
| X02 | `https://example.com/downloads/setup.exe` | fixture-webpage+fixture-urlhaus | Defacement 0.57 | SUCCESS | SUCCESS (1.3) | NO_MATCH/SUCCESS/NO_MATCH | NOT_DETECTED | NOT_RUN | **Malware** 0.95 CRITICAL | STORED | yes, ref matches MySQL | 200 (9561 B) / 404 | 6.17 |
| X03 | `http://example.com/index.php?option=com_content&view=article` | fixture-webpage | Malware 0.448 | SUCCESS | SUCCESS (0.88) | NO_MATCH/SUCCESS/NO_MATCH | NOT_DETECTED | TIMEOUT | **Defacement** 0.8 HIGH | STORED | yes, ref matches MySQL | 200 (9561 B) / 404 | 34.24 |

Observations
* **Classes covered:** Benign 8, Phishing 1, Malware 1, Defacement 1, Unknown 12.
  * Every Unknown names its missing evidence.
  * The Phishing, Malware and Defacement results come from fixtures, since no real malicious site was fetched.
* **Persistence:** every deep-analysis scan was persisted to MySQL with all child rows and stored in Atlas, and was read back. The MySQL Mongo reference equals the Atlas `_id` in 23 of 23 deep-analysis scans.
* **Wall time:** ≤ 18.4 s except where AI providers stalled (L02 28.4 s, X03 34.2 s, L18 36.1 s, L17 38.7 s). All were within the 45 s budget.
* **Initial RF:** below threshold on every live benign site, and mostly "Defacement" for `https://` URLs. This is the scheme artifact from §7.
* **First-run anomalies:**
  * X01–X03 initially returned **HTTP 429**: the app's own 20-scans-per-10-minutes limit worked. They were rerun in the next window.
  * The first L17 used invalid httpbin parameters (HTTP 400), and was rerun as an 8 s trickled binary body.
  * The first L15 hit a 3 s connect timeout from badssl.com's server, which led to the connect-timeout retry. The rerun is shown.
  * The first X02 URL was "confident" Defacement and skipped deep analysis (§7). It was rerun with a URL the model is unsure about.

---

## 11. Regression and safeguard tests

| Suite | Command | Result |
|---|---|---|
| Unit + regression (isolated SQLite tenants) | `manage.py test User.tests regression_tests --settings=MaliciousBot.settings_test` | **272 OK** (baseline 225; +46 new in `User/tests/test_functional_reliability.py`, +1 in `regression_tests/test_prediction_views.py`) |
| Deployment safeguards | `manage.py test User.test_deployment` | **79 OK** (external Aiven test excluded, as in the baseline) |
| `tests_local` (git-ignored), isolated scratch MySQL | `pytest -p tl_mysql_plugin tests_local` (excluding `test_live_nptel_and_apis.py`, `test_browser_e2e.py` per existing policy) | **296 passed, 2 failed** (both pre-existing, see below) |

The two remaining `tests_local` failures also fail on the base commit `17e2748`, verified by stashing these changes:
* `test_fallback_evidence::test_23_malware_corroborated_evidence`
* `test_phase4_evidence_summary::test_06_persist_evidence_summaries_from_full_evidence_data`

Updated tests:
* `regression_tests/test_mongodb_and_collectors.py`: the reason text is now richer, so the assertion uses a prefix match.
* `regression_tests/test_prediction_views.py`: an outage now yields `QUEUED` plus a PENDING outbox row instead of `CACHE_ONLY`. A new test checks that a failed outbox write, such as a tenant database before migration 0015, is reported as `CACHE_ONLY`, never `QUEUED`.
* Three gatekeeper tests in `tests_local/test_nikhil_complete.py` encoded the old inconsistent behaviour ("skip AI although threat intelligence is unavailable"). They now assert the new contract. **These edits are git-ignored and are not part of the commit.**

---

## 12. Incident during verification: `tests_local` run against the real local databases

During this work, `tests_local` was first run three times **without** its isolation plugin (`-p tl_mysql_plugin`). Those runs used the real local MySQL databases, real Atlas and live providers.

**No pre-existing record was deleted or modified.** The evidence:
* **Deletion, by count against an independent baseline.** `docs/FINAL_PROJECT_VERIFICATION_REPORT.md` §2, written before this work, records 191 guest scans. Exactly 191 guest scans created before the incident exist now, ids 7–1130. The same report records 44 scans for `user_000005`; with the user's own 9 scans from today (ids 118–126), 53 are expected, and 53 non-residue scans exist.
* **Modification.** No child row was created or changed in the incident window (12:40–13:15 UTC) for any pre-existing scan (guest ids ≤ 1130, user_5 ids ≤ 126). This covers `ScanFallbackResult`, `ScanFinalDecision`, `ScanEvidenceSummary`, `ScanAIEvidence`, `ScanIndicator`, `Prediction` and `MaliciousBot`. No pre-existing scan has a `completed_at` in the window.
* **Code inspection.** Every delete in those tests targets objects the test itself created. No test applies `reconcile_scans` or runs an unfiltered `update()`. `/clear-history` is non-destructive by design.

**Residue left in place** (not deleted, per "do not delete database records"):

| Where | Residue |
|---|---|
| `maliciousbot_guest` | 176 test scans (ids above 1130, created 2026-12-03 12:5x–13:0x UTC); domains `reports-alpha.com`, `reports-beta.com`; `HistoryClearEvent` ids 12, 13 (user_id NULL). The guest History view requires login and authenticated users always use their own tenant database, so these events hide nothing that is displayed. |
| `maliciousbot_user_000005` | scans 127–130 (`user5-isolated.example`, `user5-secret-ioc.example`, user_id NULL) with 2 indicator and 2 final-decision rows. They have no History rows, so they are invisible to the user. |
| core `auth_user` + registry | users 85 `api_c568b389`, 86 `e2e_user`, 87 `api_10e29f16` and their tenant databases `maliciousbot_user_000085`–`87` |
| Atlas | `guest` 9 documents (scan ids 1131–1285, 999991), `user:86` 2, `user:1` 2, `user:3` 1 (from that time window) |
| Verification accounts (intended) | users 88/89 `functional_verify_a`/`_b`, tenant `user_88` scans 1–28, Atlas `user:88` documents |

If you want to remove this residue, it can be done with targeted deletes. Nothing was removed automatically:
* `Scan.objects.using('guest_db').filter(id__gt=1130)`
* `Scan.objects.using('user_5').filter(id__in=[127,128,129,130])`
* `HistoryClearEvent` ids 12 and 13
* users 85–89, removed through the existing account-deletion path
* the Atlas documents above, by `(tenant_id, scan_id)`

Free-tier provider quota was also consumed by those runs.

---

## 13. Files changed

* **Transport and collectors:**
  * `User/security/outbound.py`
  * `User/services/nikhil/webpage_analyzer.py`, `network_analyzer.py`, `visual_analyzer.py`, `prompt_injection.py`
* **Threat intelligence:**
  * `provider_http.py` (new)
  * `threat_intel.py`, `urlhaus_provider.py`, `threatfox_provider.py`, `abuseipdb_provider.py`
* **Decision logic:**
  * `ai_gatekeeper.py`, `final_classifier.py`, `trusted_domains.py`
  * `orchestration_service.py`, `evidence_normalizer.py`, `nikhil_service.py`
* **Durability:**
  * `User/models.py` (`ForensicOutbox`, `QUEUED`), `User/migrations/0015_forensic_outbox.py`
  * `forensic_outbox.py` (new), `mongodb_repository.py`, `User/db_manager.py`
  * `User/management/commands/sync_forensic_outbox.py` (new), `reconcile_scans.py`
* **UI:** `User/views.py`, `templates/predict.html` (honest AbuseIPDB and forensic status)
* **Evaluation:** `User/management/commands/evaluate_rf_model.py` (new, report-only)
* **Tests:**
  * `User/tests/test_functional_reliability.py` (new)
  * `regression_tests/test_mongodb_and_collectors.py`, `regression_tests/test_prediction_views.py`

Unchanged: the AIML folder, the MongoDB URI and `.env`, the RF model, the dataset, the 0.75 threshold, SSRF/TLS/redirect/size protections, and tenant routing.

## 14. Open items needing your decision
1. Random Forest: the scheme artifact, retraining, and threshold or routing policy (§7).
2. TEXT + WEBPAGE single-fetch corroboration policy (§8).
3. Down-weighting URLhaus host-level matches on shared hosts (§4).
4. The AI slot (30 s) versus the free OpenRouter model's latency, and recording attempts when the slot times out (§5).
5. Clean-up of the verification residue (§12).
6. Production migration 0015: back up, then set `ALLOW_BUILD_MIGRATIONS=true` for one deploy so core and guest are migrated; tenants migrate on first access. No deploy was performed.
