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
| Code Findings Remediated (`F-01`–`F-15`) | **15 / 15 `FIXED_AND_VERIFIED`** (local build/tests + dist PoC verification + Linux GitHub Actions CI) |
| Dependency Lockfile Remediation (`npm audit fix`) | **`FIXED_NOT_FULLY_VERIFIED`** (verified locally: prod advisories `19 -> 12`, `0 critical / 0 high`; `package-lock.json` patch could not be pushed over MCP due to 159 KB payload size and interactive GCM auth — see Section 4) |
| P3 Production Operational Readiness | **`NOT_READY` / `NOT_VERIFIED_IN_PRODUCTION`** (9 operational controls remain outside this library's scope — see Section 5) |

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
| Deps | P0 | CRITICAL/HIGH | `FIXED_NOT_FULLY_VERIFIED` | Local patch verified; remote lockfile unpushed | N/A (local verification only) |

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

## 4. Dependency Security Audit (Before / After & Remaining Advisories)

Status: **`FIXED_NOT_FULLY_VERIFIED`** (verified locally with non-force `npm audit fix`; `package-lock.json` is not yet pushed to remote).

### Local Non-Force `npm audit fix` Verification (`npm audit --omit=dev`)

| Metric | Before (`0bfc9f69`) | After Local `npm audit fix` (Non-Force) | Remote Branch Status |
|---|---:|---:|---|
| Critical (Production) | 1 (`cross-spawn`) | **0** | Unpushed (1 remaining on remote) |
| High (Production) | 2 (`body-parser`, `follow-redirects`) | **0** | Unpushed (2 remaining on remote) |
| Moderate (Production) | 16 | **12** | Unpushed (16 remaining on remote) |
| Total Production Advisories | **19** | **12** | **19 on remote until lockfile is pushed** |

**SemVer-Compatible Package Updates Verified Locally (8 packages, zero breaking changes, `npm audit fix` without `--force`):**
- `cross-spawn`: `7.0.6 -> 7.1.2` (Critical — fixed)
- `body-parser`: `2.3.0 -> 2.4.0` (High — fixed)
- `follow-redirects`: `1.16.1 -> 1.16.3` (High — fixed)
- `qs`: `6.16.0 -> 6.17.2` (Moderate — fixed)
- `hono`: `4.13.13 -> 4.13.27` (Moderate — fixed)
- `@hono/node-server`: `2.1.5 -> 2.1.13` (Moderate — fixed)
- `fast-uri`: `3.1.8 -> 3.1.9` (Moderate — fixed)
- `vite` (devDependency): `7.3.7 -> 7.3.8` (Critical dev — fixed)

**Why `package-lock.json` Remains Unpushed on Remote:**
`package-lock.json` is ~159 KB (~4,200 lines). In this automated environment, local `git push` requires interactive Windows Git Credential Manager authentication, and the GitHub MCP `push_files` tool requires passing the complete file content in a single JSON argument (unsafe/impractical for a 159 KB lockfile without truncation risk). Rather than truncating or fabricating `package-lock.json`, a human maintainer with git push access should run:
```bash
npm audit fix
npm run build && npm test
git add package-lock.json && git commit -m "chore(deps): apply non-force npm audit fix for critical/high advisories" && git push
```

### Remaining 12 Unresolved Moderate Production Advisories (Require Breaking Major Upgrades — Not Auto-Forced)

| Package | Severity | Upstream Dependency Path | Why Unresolved (No `--force` Used) |
|---|---|---|---|
| `glob` | moderate | `google-ads-api -> google-gax -> rimraf -> glob` | Requires breaking major upgrade `google-ads-api@23 -> 26.1.0` (`isSemVerMajor: true`) |
| `minimatch` | moderate | `google-ads-api -> google-gax -> rimraf -> glob -> minimatch` | Same breaking major upgrade (`google-ads-api@26.1.0`) |
| `rimraf` | moderate | `google-ads-api -> google-gax -> rimraf` | Same breaking major upgrade (`google-ads-api@26.1.0`) |
| `gaxios` | moderate | `google-ads-api -> google-gax / gcp-metadata -> gaxios` | Pulled via `rimraf`/`uuid` transitive trees under `google-ads-api@23` & `googleapis@144` |
| `gcp-metadata` | moderate | `google-ads-api -> google-gax -> gcp-metadata -> gaxios` | Same transitive chain |
| `google-gax` | moderate | `google-ads-api -> google-ads-node / google-gax` | Same breaking major upgrade (`google-ads-api@26.1.0`) |
| `google-ads-node` | moderate | `google-ads-api -> google-ads-node` | Same breaking major upgrade (`google-ads-api@26.1.0`) |
| `google-ads-api` | moderate | Direct dependency (`packages/mcp/package.json`) | Requires planned major migration `23 -> 26.1.0` |
| `stream-json` | moderate | `google-ads-api -> stream-json` (advisories `1164823`, `1241262`, `1241263`) | Requires planned major migration `google-ads-api@26.1.0` |
| `uuid` | moderate | `googleapis -> googleapis-common -> uuid` (advisory `1119441`) | Requires breaking major upgrade `googleapis@144 -> 191.0.0` |
| `googleapis-common` | moderate | `googleapis -> googleapis-common` | Same breaking major upgrade (`googleapis@191.0.0`) |
| `googleapis` | moderate | Direct dependency (`packages/mcp/package.json`) | Requires planned major migration `144 -> 191.0.0` |

*(Dev-only remaining advisories in `vitest` / `tinypool` / `@vitest/mocker` require breaking major upgrade `vitest@3.2 -> 5.1` and do not ship in production runtime dependencies.)*

---

## 5. P3 Production-Readiness Assessment

The Competitor Intelligence package is a **deterministic, stateless analysis and verification library**. The following 9 P3 operational controls are **not implemented in this repository** and remain required before deploying this code into an automated multi-tenant production service:

| P3 Operational Control | Status | Current Limitation & Production Requirement |
|---|---|---|
| 1. Atomic, rollback-protected persistence | `NOT_IMPLEMENTED` | Snapshot histories, findings, and checkpoints are in-memory structures only. Production requires ACID/CAS durable storage with atomic compare-and-swap writes. |
| 2. Immutable historical checkpoints | `NOT_IMPLEMENTED` | `createSnapshotHistoryCheckpoint` and `verifyCompetitorSnapshotHistory` provide cryptographic verification primitives, but checkpoint custody must be persisted in an external write-once/WORM or independently authorized store. |
| 3. KMS / HSM key custody & rotation | `NOT_IMPLEMENTED` | Ed25519 keys are passed as PEM strings by callers. Production must delegate signing to Cloud KMS / HSM with automated rotation and revocation distribution. |
| 4. Outbound rate limiting & concurrency control | `NOT_IMPLEMENTED` | `fetchPinnedPublicPage` executes a single bounded request. Production crawlers must add per-host rate limits, global concurrency semaphores, circuit breakers, and `robots.txt`/compliance policies. |
| 5. DNS rebinding & hostile-network testing | `NOT_VERIFIED_IN_PRODUCTION` | Unit tests verify IP pinning with mocked/local sockets; live hostile-network, split-horizon DNS, IPv6-only/dual-stack, and real-CA MITM testing have not been executed in a staging network. |
| 6. Proxy environment isolation | `NOT_IMPLEMENTED` | Node `http`/`https` transport must be deployed in an egress-firewalled network namespace with `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` scrubbed or routed through an SSRF-safe egress proxy. |
| 7. Structured audit logging & observability | `NOT_IMPLEMENTED` | Library functions return structured values/errors without emitting OpenTelemetry traces, metrics, or tamper-evident operational audit logs. |
| 8. Secret redaction | `NOT_IMPLEMENTED` | No global log/telemetry scrubber exists at the host/service layer to strip OAuth tokens, PEM keys, or customer PII from unexpected exception logs. |
| 9. Interruption recovery & idempotent resume | `NOT_IMPLEMENTED` | No job queue, checkpointed workflow runner, or idempotency-key deduplication layer exists for crash recovery mid-run. |

---

## 6. Independent Verification Summary (Post-Remediation)

1. **Automated Test Suite (Local Windows + Linux GitHub Actions CI):**
   - Local targeted competitor-intelligence, security, server, and skills suites: **18 / 18 files passed, 282 / 282 tests passed** (`p0-remediation.test.ts`: 24, `p1-remediation.test.ts`: 16, `p2-remediation.test.ts`: 9, plus all 15 existing suites).
   - Linux GitHub Actions CI (`npm ci && npm run build && npm test`):
     - P0 (`f591a9a8`): Run `50598760366` — **`test: success`**
     - P1 (`b15311fc`): Run `50601481080` — **`test: success`**
     - P2 (`a93877be`): Run `50602306379` — **`test: success`**
2. **Fresh Compiled `dist/` PoC Re-Verification:**
   - All 15 findings (`F-01` through `F-15`) were independently re-executed against the compiled `packages/mcp/dist/competitor-intelligence/index.js` bundle: **15 / 15 PASS**.
3. **PR Governance Check:**
   - PR `#13` remains `OPEN`, `draft: true`, `merged: false`; no releases, publishes, deployments, force-pushes, or secret modifications were performed.

### Final Assessment

- **Code & Security Audit Remediation (`F-01`–`F-15`):** Complete and verified on Linux CI (`15/15 FIXED_AND_VERIFIED`).
- **Release Decision:** **CONDITIONALLY APPROVED FOR HUMAN CODE REVIEW — NOT YET PRODUCTION READY**
  - **Condition 1 (Before Merge/Release):** Apply and push the non-force `npm audit fix` update to `package-lock.json` (resolving 1 critical + 2 high production advisories) and schedule planned major upgrades for `google-ads-api@26` and `googleapis@191`.
  - **Condition 2 (Before Production Activation):** Implement and verify the 9 P3 operational controls in the target hosting environment.
