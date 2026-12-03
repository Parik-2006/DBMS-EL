# System Architecture & Technical Specification

## 1. System Overview

MaliciousBot is an enterprise-grade hybrid malicious URL detection and investigation system that pairs a fast, deterministic Random Forest machine learning pipeline (**Primary Analysis**) with a comprehensive, evidence-corroborating deep analysis fallback subsystem (**Secondary Deep Analysis**).

```text
                                  USER URL
                                     │
                                     ▼
                      PRIMARY ANALYSIS / RANDOM FOREST
                                     │
                           Confidence >= 0.75?
                          /                  \
                        YES                   NO
                        /                       \
                       ▼                         ▼
             CONFIDENT ML PATH           UNCERTAIN HANDOFF
             pari_prediction             pari_prediction
             pari_scan_features          pari_scan_features
             pari_final_decision                 │
                                                 ▼
                                        MYSQL HISTORICAL
                                      INTELLIGENCE CONTEXT
                                                 │
                                                 ▼
                                      SECONDARY DEEP ANALYSIS
                                                 │
                    ┌────────────────────────────┼────────────────────────────┐
                    ▼                            ▼                            ▼
                 WEBPAGE                      NETWORK                       VISUAL
                    │                            │                            │
                    ├────────────────────────────┼────────────────────────────┤
                    ▼                            ▼                            ▼
               THREAT INTEL               PROMPT INJECTION                 TRUSTED
                    │
                    └────────────────────────────┬────────────────────────────┘
                                                 │
                                                 ▼
                                              MONGODB
                                         Full Detailed Case
                                                 │
                                                 ▼
                                           AI GATEKEEPER
                                                 │
                                                 ▼
                                          GEMINI / FREE AI
                                                 │
                                                 ▼
                                            AI EVIDENCE
                                                 │
                                                 ▼
                                       EVIDENCE CORROBORATION
                                                 │
                                                 ▼
                                           FINAL DECISION
                                            /          \
                                           ▼            ▼
                                         MYSQL       MONGODB
                                   Structured Record  Full Case
```

---

## 2. Primary Analysis Core Machine Learning Pipeline

### 2.1 Baseline Dataset & Model Training
- **Dataset**: `static/dataset/Phishing.csv` (balanced baseline containing Benign, Defacement, Phishing, Malware samples).
- **Model**: `RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)`.
- **Classes**:
  - `0`: Benign
  - `1`: Defacement
  - `2`: Phishing
  - `3`: Malware
- **Confidence Threshold**: 0.75 (predictions with maximum class probability $\ge 0.75$ are classified as `CONFIDENT`; $< 0.75$ are routed to `UNCERTAIN` for deep fallback analysis).

### 2.2 Exact 10 Primary Analysis Feature Extractors
The 10 feature extractors are implemented in `MLPredictionService.extract_pari_features(url)` and persisted to MySQL table `pari_scan_features`:
1. `url_len`: Length of URL string after stripping protocol prefixes and `www.`.
2. `letters_count`: Number of alphabetic characters (`isalpha()`) in the URL.
3. `digits_count`: Number of numeric digits (`isdigit()`) in the URL.
4. `special_chars_count`: Number of punctuation characters (`string.punctuation`) in the URL.
5. `shortened`: Binary indicator (1/0) matching known URL shortening domains (`bit.ly`, `tinyurl.com`, `t.co`, etc.).
6. `abnormal_url`: Binary indicator (1/0) indicating whether hostname is present and matched in the URL path.
7. `secure_http`: Binary indicator (1 if protocol scheme is `https`, 0 otherwise).
8. `have_ip`: Binary indicator (1 if URL contains an IPv4 or hexadecimal IP address instead of domain).
9. `url_region`: Hash-encoded integer (`hash_encode(get_url_region(pri_domain))`) mapping TLD to 180+ regions or "Global".
10. `root_domain`: Hash-encoded integer (`hash_encode(str(pri_domain))`) representing the primary domain.

---

## 3. Historical Intelligence & Context Feeding

Before deep analysis begins, `HistoricalIntelligenceService` queries MySQL historical data to provide Secondary Deep Analysis with bounded historical context:
1. **Exact URL History**: Prior occurrences, first seen, last seen, classification history.
2. **Domain Profile**: Prior scan counts, distinct URLs on domain, mixed history status, repeated threat indicators.
3. **Exclusion of Active Scan**: Strict `exclude_scan_id` ensuring a scan never evaluates against itself.
4. **Non-Destructive Visibility**: Respects user's `history_clear_events` boundary for UI while preserving ground truth.
5. **No Direct Malicious Verdicts from History**: Historical evidence acts strictly as supporting context; mixed history generates `mixed historical evidence`, not an automatic threat verdict.

---

## 4. Secondary Deep Analysis Deterministic Fallback & Collectors

1. **Webpage / DOM Analyzer (`WebpageAnalyzer`)**: Fetches HTML safely, detects password forms, cross-domain form targets, hidden iframes/content, eval-style scripts, executable download links and defacement/credential phrases. Since Phase 1 every fetch goes through the SSRF-safe outbound policy (`User/security/outbound.py`, DNS-pinned, per-hop redirect validation).
2. **Network / DNS / SSL Analyzer (`NetworkAnalyzer`)**: Resolves IP addresses, reverse DNS, and inspects SSL/TLS certificates.
3. **Visual / Screenshot Analyzer (`VisualAnalyzer`)**: Headless Playwright/Chromium captures a screenshot only (no image analysis / perceptual hashing). Since Phase 1 the browser's traffic is forced through the pinned outbound transport (black-hole proxy + `route.fulfill`); disable with `VISUAL_ANALYSIS_ENABLED=false`.
4. **Threat Intelligence Engine (`ThreatIntelService`)**: Queries ThreatFox, URLhaus, AbuseIPDB with strict `free_only_guard` preventing commercial/paid API access.
5. **Prompt-Injection Detector (`PromptInjectionDetector`)**: Neutralizes adversarial prompt injections targeting LLMs.
6. **AI Analysis Engine (`AIAnalyzer` + `AIGatekeeper` + `EvidenceNormalizer`)**:
   - Evaluates if AI analysis is genuinely required.
   - Normalizes evidence (stripping credentials, cookies, tokens).
   - Calls Google Gemini 2.5 Flash Free (or OpenRouter backup) strictly as an advisory source.
   - AI is **never** the final authority.

---

## 5. Corroboration Engine (`FinalClassifier`) & Storage Separation

The `FinalClassifier` corroborates multi-family evidence deterministically:
1. **Initial RF Prediction** is permanently stored in `pari_prediction`.
2. **Fallback Analysis** is stored in `pari_scan_fallback`.
3. **Family Evidence Summaries** are stored in `pari_evidence_summary`.
4. **AI Advisory Evidence** is stored in `pari_ai_evidence`.
5. **Authoritative Final Decision** is stored in `pari_final_decision`.
6. **Full Investigation Case** is persisted to MongoDB Atlas collection `deep_analysis_cases`.

---

## 6. DBMS Intelligence & Reporting Layer (`DBMSReportingService`)

The DBMS Intelligence reporting layer in `User/services/dbms_reporting_service.py` provides 15 high-performance, read-only SQL queries with zero N+1 queries and full parameterization:
1. Initial ML uncertainty (`confidence < 0.75`)
2. Initial vs final decision disagreement
3. Fallback usage analysis
4. AI module usage tracking
5. AI vs final decision disagreement
6. Evidence family counts per scan
7. Threat indicator frequency
8. Threat indicator co-occurrence
9. Domain intelligence profile
10. Mixed-history domains
11. Suspicious Primary Analysis feature combinations
12. SQL_HISTORY collector usage
13. Evidence provenance reporting
14. Final risk distribution
15. Full scan investigation summary

## Investigation reliability (integrated 2026-12-03)
* **Execution model:** SECONDARY DEEP ANALYSIS collectors (webpage, network, visual, threat intelligence) run on a
  process-wide bounded thread pool (`SECONDARY_ANALYSIS_WORKERS`, default 8). Each collector has its own limit,
  measured from submission, inside the overall budget `NIKHIL_MAX_SECONDS` (45 s). Threat intelligence starts as
  soon as network evidence (resolved IP) is available; reverse DNS overlaps the HEAD request and TLS inspection.
* **Deadlines:** page bodies are read against a total deadline (8 s); DNS and reverse DNS are bounded per call;
  Playwright launch 10 s; at most `VISUAL_MAX_CONCURRENT` screenshots at a time. No process-global socket timeout.
* **Completeness:** collector statuses and timings are recorded; an incomplete investigation cannot be Benign
  (it becomes Unknown / needs review).
* **Privacy:** targets go to external TI/LLM providers only if verifiably public (fail closed).
* **Idempotency:** one scan per form submission, across gunicorn workers, via the shared database cache.
See `docs/INVESTIGATION_RELIABILITY_REPORT.md`.
