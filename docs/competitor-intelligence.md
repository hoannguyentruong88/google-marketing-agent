# Competitor Intelligence (V1.0–V1.60)

## Scope and Security Boundaries

Competitor Intelligence provides read-only MCP tools and deterministic analysis modules for evidence governance, public competitor observation, authorized customer Google Marketing cross-checks, and auditable reporting.

- **Strict source-plane isolation**: `PUBLIC_COMPETITOR`, `CUSTOMER_GOOGLE_ACCOUNT`, `THIRD_PARTY_PROVIDER`, and `USER_SUPPLIED` remain strictly separated.
- **No private competitor account access**: Google Ads, GA4, GTM, and GSC analyses inspect authorized customer accounts only. No competitor private Ads, GA4, GTM, or GSC access is claimed or performed.
- **No fabricated competitor KPIs**: Public competitor observations and hypotheses cannot assert competitor spend, budget, CPA, ROAS, revenue, conversion rate, or bidding strategy.
- **Missing data is never zero**: Unknown coverage, missing timestamps, and unavailable sources remain explicitly `unknown` / `null`.
- **Fail-closed network and trust controls**: URL parsing rejects private/local/reserved hosts, IP literals, credentials, and non-standard ports; DNS policy enforces public IPv4 only; the Node HTTP/HTTPS transport pins connections to validated IPv4 addresses while preserving Host and TLS SNI/certificate verification.

## MCP Tools (Read-Only, `noAccount: true`)

- `competitor_research`: validates 1–5 competitor domains, same-origin landing pages, and requested modules (`SCOPE_READY_NOT_CRAWLED`).
- `competitor_compare`: validates evidence policies, strict ISO 8601 provenance, and builds a deterministic conservative opportunity matrix.
- `competitor_report`: validates and normalizes supplied evidence and renders safe Markdown or formula-neutralized CSV with per-record and evidence-set SHA-256 checksums.

## Module Overview (V1.11–V1.60)

- **Trust, Key Lifecycle & Transport (V1.11–V1.26)**: `key-registry.ts`, `key-lifecycle.ts`, `key-lifecycle-integrity.ts`, `key-lifecycle-registry.ts`, `key-registry-snapshot.ts`, `key-registry-chain.ts`, `key-lifecycle-consistency.ts`, `key-registry-checkpoint.ts`, `source-collection.ts`, `network-policy.ts`, `pinned-transport.ts`, `pinned-http-client.ts`, `public-source-fetch.ts`.
- **Provenance & Core Quality Controls (V1.27–V1.40)**:
  - `provenance-integrity.ts` (V1.34): strict ISO 8601 timezone/calendar validation, sourceType/sourcePlane/scope/evidenceClass consistency, runtime validation, and non-mutating normalization at ingestion boundaries.
  - `source-coverage.ts` (V1.35): explainable complete/partial/unknown coverage scoring without coercing missing data to zero.
  - `evidence-freshness.ts` (V1.36): configurable per-source freshness policies evaluated strictly against `observedAt`, never assuming `collectedAt === observedAt`.
  - `cross-source-consistency.ts` (V1.37): cross-source agreement/conflict detection refusing to merge incomparable periods, segments, or measurement definitions.
  - `confidence-calibration.ts` (V1.38): transparent rule-based confidence calibration immune to duplicate-source inflation.
  - `change-detection.ts` (V1.39): deterministic raw and noise-filtered public HTML fingerprints distinguishing meaningful page/metadata changes from HTML/tracking noise.
  - `intelligence-report.ts` (V1.40): structured intelligence report separating verified observations, public observations, third-party estimates, hypotheses, and unknowns.
- **Advanced Competitor Analysis (V1.41–V1.45)**: `landing-page-analysis.ts`, `messaging-analysis.ts`, `tracking-observation.ts`, `intent-content-comparison.ts`, `opportunity-prioritization.ts`.
- **Google Marketing Analysis (V1.46–V1.50)**: `google-ads-alignment.ts`, `ga4-measurement-gaps.ts`, `gtm-observations.ts`, `gsc-opportunities.ts`, `compatible-comparison.ts`.
- **Intelligence Engine (V1.51–V1.55)**: `evidence-graph.ts`, `historical-snapshots.ts`, `change-significance.ts`, `opportunity-dedup.ts`, `recommendations.ts`.
- **Executive Reporting, Contracts & Exports (V1.56–V1.60)**: `structured-report.ts`, `recommendation-package.ts`, `dashboard-contracts.ts`, `report-exports.ts`, and `packages/mcp/test/readiness-e2e.test.ts`.

## Operational Limitations & Readiness Notice

- Automated scheduled crawling, Ads Transparency Center API queries, persistent checkpoint storage, and remote key distribution remain out of scope unless explicitly integrated and verified in a target runtime environment.
- Passing unit and E2E tests verifies deterministic library and security-boundary behavior; live deployment readiness still requires environment-specific runtime and integration verification.
- See [V1.60 Remediation Report](./remediation-v1.60.md) for the complete remediation record of audit findings `F-01` through `F-15`, dependency security audit results, and P3 operational readiness gaps.
