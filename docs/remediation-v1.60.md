# V1.60 Remediation Report — Independent Audit Findings (F-01 through F-15)

## 1. Executive Summary & Target Metadata

| Field | Value |
|---|---|
| Repository | `hoannguyentruong88/google-marketing-agent` |
| Feature Branch | `feat/competitor-intelligence-v1-11-key-lifecycle` |
| Base Branch | `feat/competitor-intelligence-v1-10-trusted-key-registry` |
| Pull Request | `#13` (`OPEN`, `DRAFT = true`, `MERGED = false`) |
| Audited Baseline HEAD (V1.60) | `0bfc9f698b2dd6b1cd029dc9b9ba322df382fd2d` (CI run `50596219764`) |
| Phase P0 Commit | `f591a9a8464ded744e6abf5cc9bb08e1022093d2` (CI run `50598760366` — `test: success`) |
| Phase P1 Commits | `8850bc9b591469a0c376b3c1ef77736c561482ed`, `b15311fcb189779f3c8e196bc9f920a854572b27` (CI run `50601481080` — `test: success`) |
| Phase P2 Commit | `a93877be11d114a99d91ef8ac6b37bb9efd9f0f8` (CI run `50602306379` — `test: success`) |
| P0 Lockfile Commit | `7e450d99f2d831fe581122ad63b1eda615462cf1` (non-force `package-lock.json` remediation, pushed to PR #13) |
| P3.1 Redaction Commit | `e82992d8fa8896ad71b0e952e4aa02d9f0717390` (centralized secret redaction across application boundaries) |
| P3.2.1 SQLite Core Commit | `96891021338b0e4f8c1c225b70076aca0a65db00` (standalone SQLite WAL persistence core with `better-sqlite3@12.9.0`) |
| R1/R2 Hardening Commit | `b2c8b11d14be1024624a828338b08deb713635f6` (pinned Host/SNI pre-network validation + mandatory hidden OAuth secret input; CI run `50741635961` — `test: success`) |
| Code Findings Remediated (`F-01`–`F-15`) | **15 / 15 `FIXED_AND_VERIFIED`** (local build/tests + dist PoC verification + Linux GitHub Actions CI) |
| Dependency Lockfile Audit (`F-17`, local Windows audit at `b2c8b11d`) | **Local Windows audit against unmodified lockfile (`Node v22.22.2`, `npm 10.9.7`):** Production (`npm audit --omit=dev`): **0 critical, 0 high, 12 moderate, 0 low (12 total)**; All deps (`npm audit --json`): **2 critical (dev-only), 0 high, 13 moderate (12 prod + 1 dev-only), 0 low (15 total)**. P0 lockfile update `7e450d99` is pushed; Linux CI run `50741635961` verified `npm ci`, `npm run build`, and `npm test` only (did not run `npm audit`). Remaining advisories require SemVer-major upgrades (see Section 4). |
| P3 Production Operational Readiness (`F-18`) | **`PARTIAL` / `NOT_VERIFIED_IN_PRODUCTION`** (4 `PARTIAL`, 4 `NOT_IMPLEMENTED`, 1 `NOT_VERIFIED_IN_PRODUCTION`; Competitor Intelligence still lacks durable persistence integration — see Section 5) |

---

## 2. Summary Status Table (F-01 through F-15)

| ID | Phase | Severity | Status | Commit SHA | Linux CI Run |
|---|---|---|---|---|---|
| F-01 | P0 | HIGH | `FIXED_AND_VERIFIED` | `f591a9a8464ded744e6abf5cc9bb08e1022093d2` | `50598760366` (`test: success`) |
| F-02 | P0 | HIGH | `FIXED_AND_VERIFIED` | `f591a9a8464ded744e6abf5cc9bb08e1022093d2` | `50598760366` (`test: success`) |
| F-03 | P0 | HIGH | `FIXED_AND_VERIFIED` | `f591a9a8464ded744e6abf5cc9bb08e1022093d2` | `50598760366` (`test: success`) |
| F-06 | P0 | MEDIUM | `FIXED_AND_VERIFIED` | `f591a9a8464ded744e6abf5cc9bb08e1022093d2` | `50598760366` (`test: success`) |
| F-04 | P1 | HIGH | `FIXED_AND_VERIFIED` | `8850bc9b591469a0c376b3c1ef77736c561482ed` / `b15311fcb189779f3c8e196bc9f920a854572b27` | `50601481080` (`test: success`) |
| F-05 | P1 | HIGH | `FIXED_AND_VERIFIED` | `b15311fcb189779f3c8e196bc9f920a854572b27` | `50601481080` (`test: success`) |
| F-07 | P1 | HIGH | `FIXED_AND_VERIFIED` | `8850bc9b591469a0c376b3c1ef77736c561482ed` / `b15311fcb189779f3c8e196bc9f920a854572b27` | `50601481080` (`test: success`) |
| F-08 | P1 | MEDIUM | `FIXED_AND_VERIFIED` | `8850bc9b591469a0c376b3c1ef77736c561482ed` / `b15311fcb189779f3c8e196bc9f920a854572b27` | `50601481080` (`test: success`) |
| F-09 | P1 | MEDIUM | `FIXED_AND_VERIFIED` | `8850bc9b591469a0c376b3c1ef77736c561482ed` / `b15311fcb189779f3c8e196bc9f920a854572b27` | `50601481080` (`test: success`) |
| F-10 | P1 | MEDIUM | `FIXED_AND_VERIFIED` | `8850bc9b591469a0c376b3c1ef77736c561482ed` / `b15311fcb189779f3c8e196bc9f920a854572b27` | `50601481080` (`test: success`) |
| F-11 | P2 | MEDIUM | `FIXED_AND_VERIFIED` | `a93877be11d114a99d91ef8ac6b37bb9efd9f0f8` | `50602306379` (`test: success`) |
| F-12 | P2 | MEDIUM | `FIXED_AND_VERIFIED` | `a93877be11d114a99d91ef8ac6b37bb9efd9f0f8` | `50602306379` (`test: success`) |
| F-13 | P2 | LOW | `FIXED_AND_VERIFIED` | `a93877be11d114a99d91ef8ac6b37bb9efd9f0f8` | `50602306379` (`test: success`) |
| F-14 | P2 | LOW | `FIXED_AND_VERIFIED` | `a93877be11d114a99d91ef8ac6b37bb9efd9f0f8` | `50602306379` (`test: success`) |
| F-15 | P2 | LOW | `FIXED_AND_VERIFIED` | `a93877be11d114a99d91ef8ac6b37bb9efd9f0f8` | `50602306379` (`test: success`) |
| Deps | P0 | CRITICAL/HIGH (Prod) | `FIXED_LOCALLY_AUDITED` (P0 lockfile pushed in `7e450d99`; local Windows `npm audit` at `b2c8b11d` shows 0 critical/high prod, 12 moderate prod + 3 dev-only remaining requiring SemVer-major upgrades) | `7e450d99f2d831fe581122ad63b1eda615462cf1` (locally re-audited at `b2c8b11d14be1024624a828338b08deb713635f6`) | `50741635961` (`npm ci`/`build`/`test` only; CI does not run `npm audit`) |

### Follow-Up PR #13 Review Findings (`F-16` through `F-19`)

| ID | Scope | Status | Summary |
|---|---|---|---|
| F-16 | SQLite account isolation (`sqlite-store.ts`, `schema.ts`) | `IMPLEMENTED_LOCALLY` (pending commit & Linux CI) | Enforces `account = this.alias` at SQL boundaries on all operation/event/snapshot reads and writes, adds v1 -> v2 migration for `UNIQUE(account, idempotency_key)` and `trg_operations_account_immutable`, and adds cross-account regression tests. |
| F-17 | Dependency audit & report accuracy (`docs/remediation-v1.60.md`) | `UPDATED_LOCALLY` | Executed `npm ci`, `npm audit --omit=dev`, and `npm audit --json` locally on Windows against the unmodified lockfile at `b2c8b11d`; clearly separated local audit evidence from Linux CI run `50741635961` (`npm ci`/`build`/`test` only; no `npm audit`) and corrected stale advisory claims in Section 4 without modifying lockfile/dependencies. |
| F-18 | P3 readiness report accuracy (`docs/remediation-v1.60.md`) | `UPDATED_LOCALLY` | Reconciled all 9 P3 controls in Section 5 against actual source code (`PARTIAL` vs `NOT_IMPLEMENTED` vs `NOT_VERIFIED_IN_PRODUCTION`). |
| F-19 | Backup/restore `fsync` durability (`sqlite-store.ts`) | `BACKLOG_NOT_IMPLEMENTED` | Tracked explicitly as a separate hardening backlog item (not implemented in this pass — see Section 5.1). |

---

## 3. Finding-by-Finding Remediation Details

### F-01 — Unconditional Evidence Class, Scope, and KPI Guardrail Enforcement (`FIXED_AND_VERIFIED`)
- **Root Cause:** `assertEvidencePolicy` only verified plane/scope and plane/evidenceClass compatibility inside provenance validation, allowing provenance-less findings to assign `VERIFIED` or `scope: "customer"` on `PUBLIC_COMPETITOR` records, and allowing zero-width Unicode characters or `USER_SUPPLIED` competitor claims to bypass KPI guardrails.
- **Changed Files:**
  - `packages/mcp/src/competitor-intelligence/evidence.ts`
  - `packages/mcp/test/p0-remediation.test.ts`
- **Fix Summary:** Enforced `ALLOWED_SCOPES_BY_PLANE` and `ALLOWED_EVIDENCE_CLASSES_BY_PLANE` unconditionally inside `assertEvidencePolicy`, normalized invisible/zero-width Unicode before matching `UNSUPPORTED_PUBLIC_KPI`, expanded unsupported KPI patterns (profit, margin, CAC, LTV, CTR/CPC/CPM/impressions/clicks for competitor spend/performance claims), and enforced the guardrail on `USER_SUPPLIED` competitor-scoped claims.
- **Regression Tests:** `packages/mcp/test/p0-remediation.test.ts` (`F-01` describe block, 7 tests — PASS).
- **Commit / CI:** `f591a9a8464ded744e6abf5cc9bb08e1022093d2` — CI run `50598760366` (`test: success`).

### F-02 — Fail-Closed URL, Public IPv4, Redirect, Timeout, and Byte-Limit Enforcement in `fetchPinnedPublicPage` (`FIXED_AND_VERIFIED`)
- **Root Cause:** `fetchPinnedPublicPage` trusted a caller-constructed `PinnedPublicRequestPlan` without re-validating `url`, `connectAddress`, `redirectMode`, `timeoutMs`, or `maxResponseBytes`, and `validatePinnedTransportResponse` did not independently re-verify that the reported socket peer was a public IPv4 address.
- **Changed Files:**
  - `packages/mcp/src/competitor-intelligence/pinned-http-client.ts`
  - `packages/mcp/src/competitor-intelligence/pinned-transport.ts`
  - `packages/mcp/test/pinned-http-client.test.ts`
  - `packages/mcp/test/p0-remediation.test.ts`
- **Fix Summary:** Re-validated `normalizePublicHttpUrl`, `validateResolvedPublicAddresses([plan.connectAddress])`, `plan.redirectMode === "manual"`, and `PUBLIC_FETCH_LIMITS` unconditionally at entry to `fetchPinnedPublicPage`, and enforced public IPv4 peer validation in `validatePinnedTransportResponse`. Kept zero test-only overrides in production code (loopback socket tests in `pinned-http-client.test.ts` use test-local `vi.mock`).
- **Regression Tests:** `packages/mcp/test/p0-remediation.test.ts` (`F-02` describe block — PASS) and `packages/mcp/test/pinned-http-client.test.ts` (5/5 tests — PASS).
- **Commit / CI:** `f591a9a8464ded744e6abf5cc9bb08e1022093d2` — CI run `50598760366` (`test: success`).

### F-03 — Internal Hostname and Trailing-Dot Localhost Rejection in `url-safety.ts` (`FIXED_AND_VERIFIED`)
- **Root Cause:** `normalizePublicHttpUrl` did not strip trailing DNS dots before checking `localhost` and allowed single-label hostnames and reserved internal TLDs (`.internal`, `.corp`, `.lan`, `.home.arpa`, `.intranet`, `.localdomain`, `metadata.goog`).
- **Changed Files:**
  - `packages/mcp/src/competitor-intelligence/url-safety.ts`
  - `packages/mcp/test/p0-remediation.test.ts`
- **Fix Summary:** Normalized trailing dots before host checks, required multi-label public DNS hostnames, and explicitly rejected `localhost`, `.localhost`, `.local`, `.internal`, `metadata.google.internal`, `metadata.goog`, `.home.arpa`, `.intranet`, `.corp`, `.lan`, and `.localdomain`.
- **Regression Tests:** `packages/mcp/test/p0-remediation.test.ts` (`F-03` describe block — PASS).
- **Commit / CI:** `f591a9a8464ded744e6abf5cc9bb08e1022093d2` — CI run `50598760366` (`test: success`).

### F-04 — Change Detection Completeness and HTML Size Limits (`FIXED_AND_VERIFIED`)
- **Root Cause:** `extractPublicPageMetadata` ignored `<input type="submit|button" value="...">` CTAs, CTA `href` destinations, `<img alt>` attributes, and `<script type="application/ld+json">` structured data (e.g., pricing/offers), and accepted unbounded HTML strings.
- **Changed Files:**
  - `packages/mcp/src/competitor-intelligence/change-detection.ts`
  - `packages/mcp/test/p1-remediation.test.ts`
- **Fix Summary:** Added `assertHtmlByteLimit` (1 MiB bound from `PUBLIC_FETCH_LIMITS.maxBytes`), extracted `<input type="submit|button">` labels into `ctaTexts`/`ctaTargets`, normalized anchor `href` destinations via `stripTrackingParamsFromUrl` (ignoring pure UTM/click-ID churn while detecting real destination shifts), extracted `imageAlts`, canonicalized `application/ld+json` blocks into `structuredDataJsonLd`, and fingerprinted using `canonicalizeJson`.
- **Regression Tests:** `packages/mcp/test/p1-remediation.test.ts` (`F-04` describe block, 4 tests — PASS).
- **Commit / CI:** `8850bc9b591469a0c376b3c1ef77736c561482ed` / `b15311fcb189779f3c8e196bc9f920a854572b27` — CI run `50601481080` (`test: success`).

### F-05 — Traceable Evidence & Calibrated Confidence Required for `VERIFIED_ACTION` (`FIXED_AND_VERIFIED`)
- **Root Cause:** `generateExplainableRecommendations` emitted `VERIFIED_ACTION` with hardcoded `"high"` confidence and empty `evidenceIds: []` for GA4/GTM/Ads/GSC channel reports, and `buildRecommendationPackage` did not reject unbacked `VERIFIED_ACTION` items even under `failOnUnresolvedEvidence: true`.
- **Intentional Security Tightening (Documented Behavioral Change):** Callers supplying GA4, GTM, Google Ads, or GSC reports to `generateExplainableRecommendations` or `buildExecutiveIntelligenceReport` must attach `evidenceIds` referencing at least one resolved `VERIFIED` `CUSTOMER_GOOGLE_ACCOUNT` `EvidenceFinding` (and `referenceTime`) to qualify for `VERIFIED_ACTION`. Unlinked channel reports are now conservatively downgraded to `HYPOTHESIS_EXPERIMENT` with `"low"` confidence and an explicit limitation.
- **Changed Files:**
  - `packages/mcp/src/competitor-intelligence/recommendations.ts`
  - `packages/mcp/src/competitor-intelligence/recommendation-package.ts`
  - `packages/mcp/src/competitor-intelligence/structured-report.ts`
  - `packages/mcp/src/competitor-intelligence/ga4-measurement-gaps.ts`
  - `packages/mcp/src/competitor-intelligence/google-ads-alignment.ts`
  - `packages/mcp/src/competitor-intelligence/gtm-observations.ts`
  - `packages/mcp/src/competitor-intelligence/gsc-opportunities.ts`
  - `packages/mcp/test/intelligence-engine.test.ts` (updated callers with real verified `evidenceIds` + `referenceTime`)
  - `packages/mcp/test/readiness-e2e.test.ts` (updated callers with real verified `evidenceIds`)
  - `packages/mcp/test/p1-remediation.test.ts`
- **Fix Summary:** Added `evaluateChannelEvidence` calibrating channel recommendation confidence via `calibrateEvidenceConfidence` over resolved findings, downgrading unlinked items to `HYPOTHESIS_EXPERIMENT`/`low`, and failing closed in `buildRecommendationPackage` via `unbackedVerifiedActionCount` when `failOnUnresolvedEvidence: true`.
- **Regression Tests:** `packages/mcp/test/p1-remediation.test.ts` (`F-05` describe block, 2 tests — PASS).
- **Commit / CI:** `b15311fcb189779f3c8e196bc9f920a854572b27` — CI run `50601481080` (`test: success`).

### F-06 — Single-Pass Finding Normalization Across Executive Report Pipeline (`FIXED_AND_VERIFIED`)
- **Root Cause:** `buildExecutiveIntelligenceReport` normalized findings inside `buildCompetitorIntelligenceReport`, but passed unnormalized `input.findings` to `deduplicateAndPrioritizeOpportunities` and `buildEvidenceGraph`, causing mismatched `recordSha256` digests when inputs had non-UTC offsets or whitespace.
- **Changed Files:**
  - `packages/mcp/src/competitor-intelligence/structured-report.ts`
  - `packages/mcp/test/p0-remediation.test.ts`
- **Fix Summary:** Normalized all findings once via `assertEvidencePolicy` + `normalizeFindingProvenance` at the start of `buildExecutiveIntelligenceReport` and passed `normalizedFindings` identically to `coreReport`, `deduplicatedOpportunities`, `evidenceGraph`, and `recommendations`.
- **Regression Tests:** `packages/mcp/test/p0-remediation.test.ts` (`F-06` describe block — PASS).
- **Commit / CI:** `f591a9a8464ded744e6abf5cc9bb08e1022093d2` — CI run `50598760366` (`test: success`).

### F-07 — Historical Snapshot Chain Verification, Tamper Detection, and Rollback Checkpoints (`FIXED_AND_VERIFIED`)
- **Root Cause:** `historical-snapshots.ts` built chained snapshot hashes (`entryChainSha256`, `historySha256`) but lacked a verifier to detect post-hoc entry tampering, deletion, reordering, or history truncation/rollback.
- **Changed Files:**
  - `packages/mcp/src/competitor-intelligence/historical-snapshots.ts`
  - `packages/mcp/test/p1-remediation.test.ts`
- **Fix Summary:** Implemented `verifyCompetitorSnapshotHistory(history, expectedCheckpoint?)` and `createSnapshotHistoryCheckpoint(verification)` returning typed `VERIFIED | TAMPERED | ROLLBACK_DETECTED | INVALID_INPUT` outcomes, verifying sequence continuity, strict ISO chronological order, predecessor links, recomputed canonical SHA-256 chain digests, embedded fingerprint consistency, terminal `historySha256`, and external rollback checkpoint anchors.
- **Regression Tests:** `packages/mcp/test/p1-remediation.test.ts` (`F-07` describe block, 2 tests — PASS).
- **Commit / CI:** `8850bc9b591469a0c376b3c1ef77736c561482ed` / `b15311fcb189779f3c8e196bc9f920a854572b27` — CI run `50601481080` (`test: success`).

### F-08 — Canonical Public URL Source Identity Prevents Duplicate-Scrape Inflation (`FIXED_AND_VERIFIED`)
- **Root Cause:** `getCanonicalSourceIdentity` and `compare.ts:sourceIdentity` prioritized `provenance.sourceRecordId` even for `PUBLIC_COMPETITOR` / `public_page` findings, allowing repeated scrapes of the same public URL with distinct `sourceRecordId` values (or tracking query params) to inflate `independentSourceCount`.
- **Changed Files:**
  - `packages/mcp/src/competitor-intelligence/cross-source-consistency.ts`
  - `packages/mcp/src/competitor-intelligence/compare.ts`
  - `packages/mcp/test/p1-remediation.test.ts`
- **Fix Summary:** Anchored canonical source identity for public pages (`PUBLIC_COMPETITOR` or `sourceType === "public_page"` with `sourceUrl`) on tracking-param-stripped `url:<canonicalUrl>` across both `cross-source-consistency.ts` and `compare.ts`.
- **Regression Tests:** `packages/mcp/test/p1-remediation.test.ts` (`F-08` describe block — PASS).
- **Commit / CI:** `8850bc9b591469a0c376b3c1ef77736c561482ed` / `b15311fcb189779f3c8e196bc9f920a854572b27` — CI run `50601481080` (`test: success`).

### F-09 — Intra-Source Conflict Detection, Strict ISO Timestamp Validation, and Tool UTC Normalization (`FIXED_AND_VERIFIED`)
- **Root Cause:** `evaluateCrossSourceConsistency` selected `list[0]` per source without checking whether duplicate records from the same canonical source contradicted each other; trust-critical modules (`key-registry`, `key-lifecycle`, `key-lifecycle-registry`, `key-registry-snapshot`, `source-collection`) relied on permissive `Date.parse`; and `tools.ts` skipped UTC normalization for non-provenance `observedAt`.
- **Changed Files:**
  - `packages/mcp/src/competitor-intelligence/cross-source-consistency.ts`
  - `packages/mcp/src/competitor-intelligence/key-registry.ts`
  - `packages/mcp/src/competitor-intelligence/key-lifecycle.ts`
  - `packages/mcp/src/competitor-intelligence/key-lifecycle-registry.ts`
  - `packages/mcp/src/competitor-intelligence/key-registry-snapshot.ts`
  - `packages/mcp/src/competitor-intelligence/source-collection.ts`
  - `packages/mcp/src/competitor-intelligence/tools.ts`
  - `packages/mcp/test/p1-remediation.test.ts`
- **Fix Summary:** Added intra-source value conflict & type-mismatch detection across every `bySource` bucket before cross-source comparison; replaced all permissive `Date.parse` calls in trust-critical modules with `parseStrictIsoTimestamp`; and normalized non-provenance `observedAt` to canonical UTC ISO in `tools.ts`.
- **Regression Tests:** `packages/mcp/test/p1-remediation.test.ts` (`F-09` describe block, 3 non-vacuous tests — PASS).
- **Commit / CI:** `8850bc9b591469a0c376b3c1ef77736c561482ed` / `b15311fcb189779f3c8e196bc9f920a854572b27` — CI run `50601481080` (`test: success`).

### F-10 — Cryptographic Payload/Key Hardening, Canonical Hashing, Export Sanitization, and Deep Dashboard Contract Validation (`FIXED_AND_VERIFIED`)
- **Root Cause:** Signing/verification functions allowed control/newline characters in `keyId` and did not enforce `asymmetricKeyType === "ed25519"` directly in all entrypoints; `reportSha256`, `packageSha256`, and `graphSha256` hashed raw `JSON.stringify` (key-order dependent); `buildEvidenceGraph` did not reject duplicate `finding.id`; CSV sanitization missed zero-width Unicode (`U+200B`/`U+FEFF`), pipe (`|`), and multiline formula payloads; Markdown escaping retained ASCII control and Unicode BiDi override characters; and `validateDashboardContract` only validated top-level fields.
- **Changed Files:**
  - `packages/mcp/src/competitor-intelligence/integrity.ts`
  - `packages/mcp/src/competitor-intelligence/key-lifecycle-integrity.ts`
  - `packages/mcp/src/competitor-intelligence/key-registry-snapshot.ts`
  - `packages/mcp/src/competitor-intelligence/key-registry-chain.ts`
  - `packages/mcp/src/competitor-intelligence/evidence-graph.ts`
  - `packages/mcp/src/competitor-intelligence/structured-report.ts`
  - `packages/mcp/src/competitor-intelligence/recommendation-package.ts`
  - `packages/mcp/src/competitor-intelligence/report.ts`
  - `packages/mcp/src/competitor-intelligence/report-exports.ts`
  - `packages/mcp/src/competitor-intelligence/intelligence-report.ts`
  - `packages/mcp/src/competitor-intelligence/dashboard-contracts.ts`
  - `packages/mcp/test/p1-remediation.test.ts`
- **Fix Summary:** Rejected control/newline/delimiter characters in `keyId`/`signerKeyId` and enforced `ed25519` key types across signing and verification; switched report/package/graph digests to `canonicalizeJson`; rejected duplicate finding IDs in `buildEvidenceGraph`; hardened CSV cell escaping per line against invisible/BiDi/control prefixes and `[=+@\-|\t]`; stripped ASCII control and BiDi override characters in Markdown helpers; and implemented deep element-by-element validation in `validateDashboardContract`.
- **Regression Tests:** `packages/mcp/test/p1-remediation.test.ts` (`F-10` describe block, 4 tests — PASS).
- **Commit / CI:** `8850bc9b591469a0c376b3c1ef77736c561482ed` / `b15311fcb189779f3c8e196bc9f920a854572b27` — CI run `50601481080` (`test: success`).

### F-11 — Scoped Tracking Tag Observation and HTML Byte Limit (`FIXED_AND_VERIFIED`)
- **Root Cause:** `observePublicTrackingTechnologies` matched vendor regexes over raw HTML including HTML comments and visible body prose (e.g., `"We do not use OneTrust"` triggered `onetrust_cmp`), lacked an HTML size bound, and emitted `coverageStatus: "complete"` on static-HTML findings.
- **Changed Files:**
  - `packages/mcp/src/competitor-intelligence/tracking-observation.ts`
  - `packages/mcp/test/p2-remediation.test.ts`
- **Fix Summary:** Enforced `assertHtmlByteLimit`, stripped HTML comments, restricted all vendor/ID matching to extracted `<script>`, `<noscript>`, `<iframe>`, `<link>`, and `<img>` elements, and updated `trackingObservationToFinding` to emit conservative `coverageStatus: "partial"`.
- **Regression Tests:** `packages/mcp/test/p2-remediation.test.ts` (`F-11` describe block, 3 tests — PASS).
- **Commit / CI:** `a93877be11d114a99d91ef8ac6b37bb9efd9f0f8` — CI run `50602306379` (`test: success`).

### F-12 — Coverage Score Withholding Without Units and Canonical Source Aggregation (`FIXED_AND_VERIFIED`)
- **Root Cause:** `evaluateSingleSource` synthesized `score: 1` for caller-declared `coverageStatus: "complete"` without `expectedUnits`/`observedUnits`, and `scoreFindingsCoverage` counted each finding as a separate source instead of aggregating by canonical source identity.
- **Intentional Behavioral Change:** Caller-declared `coverageStatus: "complete"` without measurable unit counts now keeps `status: "complete"` while returning `score: null` (`overallScore: null`), preventing unquantified assertions from appearing as measured `1.0` ratios. `scoreFindingsCoverage` aggregates duplicate findings by `getCanonicalSourceIdentity` using conservative status ranking (`unknown < partial < complete`).
- **Changed Files:**
  - `packages/mcp/src/competitor-intelligence/source-coverage.ts`
  - `packages/mcp/test/p2-remediation.test.ts`
- **Regression Tests:** `packages/mcp/test/p2-remediation.test.ts` (`F-12` describe block, 2 tests — PASS) and `packages/mcp/test/source-coverage.test.ts` (7/7 tests — PASS).
- **Commit / CI:** `a93877be11d114a99d91ef8ac6b37bb9efd9f0f8` — CI run `50602306379` (`test: success`).

### F-13 — Consistent Tracking-Parameter Normalization in Google Ads Final URL Alignment (`FIXED_AND_VERIFIED`)
- **Root Cause:** `analyzeGoogleAdsLandingAlignment` compared raw `normalizedFinalUrl` (preserving `?utm_*` / `gclid`) against `customerLandingPage.normalizedUrl` (which stripped tracking parameters), causing false URL-mismatch warnings on normal Google Ads URLs.
- **Changed Files:**
  - `packages/mcp/src/competitor-intelligence/google-ads-alignment.ts`
  - `packages/mcp/test/p2-remediation.test.ts`
- **Fix Summary:** Normalized both URLs with `stripTrackingParamsFromUrl` prior to equality comparison.
- **Regression Tests:** `packages/mcp/test/p2-remediation.test.ts` (`F-13` describe block — PASS).
- **Commit / CI:** `a93877be11d114a99d91ef8ac6b37bb9efd9f0f8` — CI run `50602306379` (`test: success`).

### F-14 — Strict Numeric Validation for GSC Rows and Thresholds (`FIXED_AND_VERIFIED`)
- **Root Cause:** JavaScript range comparisons (`row.clicks < 0`, `row.ctr > 1`) evaluate to `false` for `NaN`, allowing `NaN`, `Infinity`, and impossible `clicks > impressions` rows to pass validation silently.
- **Changed Files:**
  - `packages/mcp/src/competitor-intelligence/gsc-opportunities.ts`
  - `packages/mcp/test/p2-remediation.test.ts`
- **Fix Summary:** Added `Number.isFinite` checks for `impressions`, `clicks`, `ctr`, `position`, `minImpressions`, and `lowCtrThreshold`, and enforced `row.clicks <= row.impressions`.
- **Regression Tests:** `packages/mcp/test/p2-remediation.test.ts` (`F-14` describe block — PASS).
- **Commit / CI:** `a93877be11d114a99d91ef8ac6b37bb9efd9f0f8` — CI run `50602306379` (`test: success`).

### F-15 — Category and Comparison-Scope Preservation in Opportunity Deduplication (Plus Compatible-Comparison Hardening) (`FIXED_AND_VERIFIED`)
- **Root Cause:** `deduplicateOpportunities` keyed solely on canonical source identities, collapsing distinct opportunity categories (e.g., `pricing` vs `tracking`) that referenced the same competitor URL. Additionally, `compareCustomerVsCompetitorCompatible` did not validate `referenceTime` on empty inputs or propagate cross-source conflicts into confidence calibration.
- **Changed Files:**
  - `packages/mcp/src/competitor-intelligence/opportunity-dedup.ts`
  - `packages/mcp/src/competitor-intelligence/compatible-comparison.ts`
  - `packages/mcp/test/p2-remediation.test.ts`
- **Fix Summary:** Included normalized `(category, comparison)` scope signatures alongside canonical `sourceIdentities` in `dedupKey`; validated and UTC-normalized `referenceTime` at entry to `compareCustomerVsCompetitorCompatible`; and propagated `evaluateCrossSourceConsistency(combined)` conflict status into `calibrateEvidenceConfidence`.
- **Regression Tests:** `packages/mcp/test/p2-remediation.test.ts` (`F-15` describe block, 2 tests — PASS).
- **Commit / CI:** `a93877be11d114a99d91ef8ac6b37bb9efd9f0f8` — CI run `50602306379` (`test: success`).

---

## 4. Dependency Security Audit (Local Windows Audit at `b2c8b11d14be1024624a828338b08deb713635f6`)

Status: **P0 Critical/High production remediation lockfile update committed and pushed** (`7e450d99f2d831fe581122ad63b1eda615462cf1`).

**Evidence Boundary (Local Windows Audit vs. GitHub Actions Linux CI):**
- **Local Windows audit evidence:** `npm ci`, `npm audit --omit=dev`, `npm audit --omit=dev --json`, and `npm audit --json` were executed **locally on Windows** (`Node v22.22.2`, `npm 10.9.7`) against the unmodified lockfile at `HEAD b2c8b11d14be1024624a828338b08deb713635f6`. Under that local audit, adding `better-sqlite3@12.9.0` in `96891021` introduced **0** new advisories.
- **GitHub Actions Linux CI evidence:** Run `50741635961` (`test: success` on `ubuntu-latest`, Node 20) verified `npm ci`, `npm run build`, and `npm test` on Linux at `b2c8b11d14be1024624a828338b08deb713635f6`, **but did not execute `npm audit`**. Accordingly, the dependency advisory counts below are **local Windows audit evidence only** and are **not** independently verified by Linux CI.

### Local Audit Output (`HEAD b2c8b11d14be1024624a828338b08deb713635f6`, Windows)

Commands executed locally on Windows against the unmodified lockfile (`Node v22.22.2`, `npm 10.9.7`):
- `npm ci` — **Exit `0`** (326 packages added, 328 audited)
- `npm audit --omit=dev` / `npm audit --omit=dev --json` — **Exit `1`** (12 moderate production advisories)
- `npm audit --json` — **Exit `1`** (15 total advisories: 2 critical dev-only, 13 moderate)

| Severity | Production (`npm audit --omit=dev`) | Dev-Only Delta | Total (`npm audit --json`) |
|---|---:|---:|---:|
| Critical | **0** | 2 (`vitest`, `tinypool`) | **2** |
| High | **0** | 0 | **0** |
| Moderate | **12** | 1 (`@vitest/mocker`) | **13** |
| Low | **0** | 0 | **0** |
| Info | **0** | 0 | **0** |
| **Total** | **12** | **3** | **15** |

**Historical P0 Non-Force Updates Already Pushed (`7e450d99f2d831fe581122ad63b1eda615462cf1`):**
- `cross-spawn`: `7.0.6 -> 7.1.2` (Critical prod — resolved)
- `body-parser`: `2.3.0 -> 2.4.0` (High prod — resolved)
- `follow-redirects`: `1.16.1 -> 1.16.3` (High prod — resolved)
- `qs`: `6.16.0 -> 6.17.2`, `hono`: `4.13.13 -> 4.13.27`, `@hono/node-server`: `2.1.5 -> 2.1.13`, `fast-uri`: `3.1.8 -> 3.1.9` (Moderate prod — resolved)
- `vite` (devDependency): `7.3.7 -> 7.3.8` (Critical dev — resolved)

### Remaining 12 Production Advisories (`npm audit --omit=dev`, All Moderate)

All 12 remaining production advisories trace to two direct dependencies in `packages/mcp/package.json` (`google-ads-api@^23.0.0` and `googleapis@^144.0.0`) whose underlying leaf advisories require SemVer-major upgrades (`google-ads-api@26.1.0` and `googleapis@191.0.0`):

| Package | Severity | Scope | Direct / Transitive | Dependency Path & Advisories | Fix Without Major Upgrade? |
|---|---|---|---|---|---|
| `google-ads-api` | moderate | Production | Direct (`packages/mcp/package.json`) | Direct -> `google-ads-node`, `google-gax`, `stream-json` | No (`google-ads-api@26.1.0`, `isSemVerMajor: true`) |
| `google-ads-node` | moderate | Production | Transitive | `google-ads-api -> google-ads-node -> google-gax` | No (leaf `glob`/`minimatch`/`rimraf` require `google-ads-api@26.1.0`; npm reports `fixAvailable: true` on intermediate node only) |
| `google-gax` | moderate | Production | Transitive | `google-ads-api -> google-gax -> rimraf` | No (`google-ads-api@26.1.0`, `isSemVerMajor: true`) |
| `rimraf` | moderate | Production | Transitive | `google-ads-api -> google-gax -> rimraf -> glob` | No (`google-ads-api@26.1.0`, `isSemVerMajor: true`) |
| `glob` | moderate | Production | Transitive | `google-ads-api -> google-gax -> rimraf -> glob` (`GHSA-3g3m-2fjr-6pw4`, `GHSA-c6wh-w8c3-cv3g`, `minimatch`) | No (`google-ads-api@26.1.0`, `isSemVerMajor: true`) |
| `minimatch` | moderate | Production | Transitive | `google-ads-api -> google-gax -> rimraf -> glob -> minimatch` (`GHSA-g3hv-75wg-m249`, `GHSA-c859-jr93-m5j4`) | No (`google-ads-api@26.1.0`, `isSemVerMajor: true`) |
| `gaxios` | moderate | Production | Transitive | `google-ads-api -> google-gax / gcp-metadata -> gaxios` (via `rimraf`, `uuid`) | No (leaves `rimraf`/`uuid` require `google-ads-api@26.1.0` / `googleapis@191.0.0`; npm reports `fixAvailable: true` on intermediate node only) |
| `gcp-metadata` | moderate | Production | Transitive | `google-ads-api -> google-gax -> gcp-metadata -> gaxios` | No (depends on `gaxios`; npm reports `fixAvailable: true` on intermediate node only) |
| `stream-json` | moderate | Production | Transitive | `google-ads-api -> stream-json` (`GHSA-528h-pc64-c93x`, `GHSA-hqr4-qq8f-hg3x`, `GHSA-mjw6-4jj6-33hc`) | No (`google-ads-api@26.1.0`, `isSemVerMajor: true`) |
| `googleapis` | moderate | Production | Direct (`packages/mcp/package.json`) | Direct -> `googleapis-common` | No (`googleapis@191.0.0`, `isSemVerMajor: true`) |
| `googleapis-common` | moderate | Production | Transitive | `googleapis -> googleapis-common -> uuid` | No (`googleapis@191.0.0`, `isSemVerMajor: true`) |
| `uuid` | moderate | Production | Transitive | `googleapis -> googleapis-common -> uuid` (`GHSA-w5hq-g745-h8pq`) | No (`googleapis@191.0.0`, `isSemVerMajor: true`) |

### Remaining 3 Dev-Only Advisories (`npm audit --json`, Excluded From Runtime Package)

| Package | Severity | Scope | Direct / Transitive | Dependency Path & Advisories | Fix Without Major Upgrade? |
|---|---|---|---|---|---|
| `vitest` | **critical** | Dev-only | Direct (`packages/mcp/package.json`) | Direct -> `tinypool`, `@vitest/mocker`, `GHSA-82fw-gwwq-j7x9` | No (`vitest@5.1.2`, `isSemVerMajor: true`) |
| `tinypool` | **critical** | Dev-only | Transitive | `vitest -> tinypool` (`GHSA-5gmw-xhrv-c9v3`, `GHSA-85c8-ppgw-ccpr`) | No (`vitest@5.1.2`, `isSemVerMajor: true`) |
| `@vitest/mocker` | moderate | Dev-only | Transitive | `vitest -> @vitest/mocker` (`GHSA-82fw-gwwq-j7x9`, `GHSA-qxg6-89mg-rqv8`) | No (`vitest@5.1.2`, `isSemVerMajor: true`) |

---

## 5. P3 Production-Readiness Assessment (Verified Against Code)

Classification scale: `IMPLEMENTED` | `PARTIAL` | `NOT_IMPLEMENTED` | `NOT_VERIFIED_IN_PRODUCTION`.

**Scope note:** The Competitor Intelligence modules (`packages/mcp/src/competitor-intelligence/*`) remain a **stateless analysis and verification library** with **zero imports of `core/persistence`**. Standalone P3.2.1 SQLite persistence (`packages/mcp/src/core/persistence/*`) and P3.1 centralized secret redaction (`packages/mcp/src/core/redaction.ts`) exist at the MCP package core layer, with concrete integration boundaries documented below.

| P3 Operational Control | Status | Code Evidence | Remaining Production Limitations |
|---|---|---|---|
| 1. Atomic, rollback-protected persistence | `PARTIAL` | `packages/mcp/src/core/persistence/` (`sqlite-driver.ts`, `schema.ts`, `sqlite-store.ts`, `types.ts`) provides SQLite WAL (`journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`, `busy_timeout`), short `BEGIN IMMEDIATE` transactions, monotonic fencing tokens, CAS `version` checks, SQLite immutability/account-isolation triggers (`F-16`), legacy JSONL import, and verified online backup/restore. | **Not integrated into Competitor Intelligence** (findings, snapshot histories, and checkpoints remain caller-supplied in memory). **Not integrated into live Ads/GTM/GA4 write paths** (`core/changelog.ts` still uses `appendFileSync` JSONL). Backup/restore lacks explicit `fsync` durability (`F-19` backlog). |
| 2. Immutable historical checkpoints | `NOT_IMPLEMENTED` | `historical-snapshots.ts` (`createSnapshotHistoryCheckpoint`, `verifyCompetitorSnapshotHistory`) and `key-registry-checkpoint.ts` provide verification primitives only. | No external write-once/WORM or independently authorized checkpoint storage exists in this repository. |
| 3. KMS / HSM key custody & rotation | `NOT_IMPLEMENTED` | `integrity.ts`, `key-lifecycle-integrity.ts`, `key-registry-snapshot.ts` accept caller-supplied Ed25519 PEM strings. | No Cloud KMS/HSM signing delegation, automated key rotation, or remote revocation distribution exists. |
| 4. Outbound rate limiting & concurrency control | `NOT_IMPLEMENTED` | `pinned-http-client.ts` bounds one request (`timeoutMs`, `maxResponseBytes`, manual redirects); `url-safety.ts` exports static `PUBLIC_FETCH_LIMITS` constants only. | No runtime per-host rate limiter, global concurrency semaphore, circuit breaker, or `robots.txt` compliance engine exists. |
| 5. DNS rebinding & hostile-network testing | `NOT_VERIFIED_IN_PRODUCTION` | `pinned-http-client.ts` & `pinned-transport.ts` enforce pre-connection URL/Host/port/TLS-SNI validation (`R1`), TOCTOU single-read snapshotting, public IPv4 DNS validation, custom `lookup` IP pinning, and post-response peer/TLS checks. | Verified only with local loopback servers and test-generated certificates; live hostile-network, split-horizon DNS, IPv6/dual-stack, and real-CA MITM testing have not been executed in a staging/production network. |
| 6. Proxy environment isolation | `NOT_IMPLEMENTED` | `pinned-http-client.ts` uses Node `http`/`https` with `agent: false` and custom `lookup`. | No egress-firewalled network namespace, `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` scrubbing, or SSRF-safe egress proxy isolation is provisioned. |
| 7. Structured audit logging & observability | `PARTIAL` | `core/changelog.ts` writes sanitized per-account JSONL; `core/persistence/sqlite-store.ts` persists append-only `operation_events` and `snapshots` protected by SQLite `BEFORE UPDATE`/`BEFORE DELETE` triggers. | No OpenTelemetry traces/metrics, no centralized structured operational logging sink, no cryptographic tamper-evident log chaining/signing, and SQLite audit tables are not yet wired into live mutation handlers. |
| 8. Secret redaction | `PARTIAL` | **Application boundaries `IMPLEMENTED`:** centralized engine (`core/redaction.ts`) integrated into MCP tool responses (`core/tool.ts`), error formatting (`core/errors.ts`, `src/index.ts`), CLI & OAuth (`src/cli.ts`, `cli/accounts.ts`, `cli/init.ts` mandatory hidden TTY input + Ctrl+C/EPIPE cleanup, `cli/oauth.ts`, `core/doctor.ts`), changelog/rollback (`core/changelog.ts`, `core/snapshot.ts`), SQLite persistence (`core/persistence/sqlite-store.ts`), and Competitor Intelligence direct report exports (`report.ts`, `report-exports.ts`). | **Host-level telemetry/logging `NOT_IMPLEMENTED`:** no process-wide crash-dump scrubber, third-party native/SDK stderr filter, or host-layer observability/telemetry redaction pipeline exists outside these application boundaries. |
| 9. Interruption recovery & idempotent resume | `PARTIAL` | `core/persistence/sqlite-store.ts` implements durable intent states (`INTENT_RECORDED`, `IN_FLIGHT`, `OUTCOME_UNKNOWN`), account-scoped `idempotency_key` deduplication (`UNIQUE(account, idempotency_key)`), fencing/CAS guards, and non-mutating `inspectRecoveryState()`. | No execution orchestrator, job queue, or single-attempt provider mutation transport is wired into live Google Ads, GTM, GA4, or Competitor Intelligence execution paths on this branch yet. |

### 5.1 Separate Hardening Backlog (Not Implemented in This Pass)

- **F-19 — Backup/Restore `fsync` Durability (`BACKLOG_NOT_IMPLEMENTED`):** `SqlitePersistenceStore.backup()` and `SqlitePersistenceStore.restoreFromBackup()` (`packages/mcp/src/core/persistence/sqlite-store.ts`) validate backups with read-only `PRAGMA integrity_check` and swap files via `renameSync`, but do not explicitly `fsync` the temporary destination file or parent directory before/after rename. Under sudden OS crash or power loss, metadata/file durability of the renamed backup or restored target is not guaranteed. Tracked as a separate P3 hardening item; intentionally not implemented in the F-16/F-17/F-18 remediation pass.

---

## 6. Independent Verification Summary (Post-Remediation)

1. **Automated Test Suite (Linux GitHub Actions CI + Local Verification):**
   - Linux GitHub Actions CI (`npm ci && npm run build && npm test`) on PR `#13`:
     - P0 (`f591a9a8`): Run `50598760366` — **`test: success`**
     - P1 (`b15311fc`): Run `50601481080` — **`test: success`**
     - P2 (`a93877be`): Run `50602306379` — **`test: success`**
     - R1/R2 (`b2c8b11d`, incorporating P0 lockfile `7e450d99`, P3.1 redaction `e82992d8`, and P3.2.1 SQLite core `96891021`): Run `50741635961` — **`test: success`** (`npm ci`, `npm run build`, and `npm test` only; workflow does not execute `npm audit`)
2. **Fresh Compiled `dist/` PoC Re-Verification (`F-01`–`F-15`):**
   - All 15 findings (`F-01` through `F-15`) were independently re-executed against the compiled `packages/mcp/dist/competitor-intelligence/index.js` bundle: **15 / 15 PASS**.
3. **PR Governance Check:**
   - PR `#13` remains `OPEN`, `draft: true`, `merged: false`; no releases, publishes, deployments, force-pushes, or secret modifications were performed.

### Final Assessment

- **Code & Security Audit Remediation (`F-01`–`F-15`, `R1`/`R2`):** Verified on Linux CI (`npm ci`, `npm run build`, `npm test`) through `b2c8b11d14be1024624a828338b08deb713635f6` (run `50741635961`, `test: success`). P0 lockfile update `7e450d99` is installed/tested by Linux CI, while `npm audit` advisory counts are verified locally on Windows only (CI does not execute `npm audit`). Follow-up `F-16`/`F-17`/`F-18` changes require commit, push, and Linux CI verification before closure.
- **Release Decision:** **CONDITIONALLY APPROVED FOR HUMAN CODE REVIEW — NOT YET PRODUCTION READY**
  - **Condition 1 (Before Merge):** Commit, push, and verify Linux CI green for `F-16`/`F-17`/`F-18`; schedule planned SemVer-major upgrades for `google-ads-api@26.1.0`, `googleapis@191.0.0`, and dev-only `vitest@5.1.2`.
  - **Condition 2 (Before Production Activation):** Close remaining `PARTIAL`, `NOT_IMPLEMENTED`, and `NOT_VERIFIED_IN_PRODUCTION` P3 operational controls (Section 5) and `F-19` backup/restore `fsync` durability (Section 5.1) in the target hosting environment.
