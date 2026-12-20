# Competitor Intelligence V1.0

## Scope
This release provides read-only MCP tools for scope validation, evidence comparison and reporting. It does not perform automated website crawling, scrape search results, access competitor Google accounts, or query an assumed unofficial Ads Transparency Center API.

## Tools
- `competitor_research`: validates 1–5 competitor domains, optional same-origin landing pages and requested research modules. Returns `SCOPE_READY_NOT_CRAWLED`.
- `competitor_compare`: validates source-plane boundaries and returns a category-level opportunity matrix from supplied findings.
- `competitor_report`: renders supplied evidence as Markdown or CSV, including explicit unavailable-source notes.

All three are registered without Google account context and are read-only. Existing Ads/GA4/GSC/GTM tools remain customer-account tools and must be described as such.

## Evidence model
`PUBLIC_COMPETITOR`, `CUSTOMER_GOOGLE_ACCOUNT`, `THIRD_PARTY_PROVIDER`, and `USER_SUPPLIED` are separate source planes. Evidence classes: `VERIFIED`, `PUBLIC_OBSERVATION`, `THIRD_PARTY_ESTIMATE`, `INFERENCE`, `UNKNOWN`.

## Security boundary
The URL helper rejects non-HTTP(S), credentials, IP literals, local/private/reserved hosts and non-standard ports. This is input validation only. It is not a complete SSRF defense: no network fetcher is enabled. Any future collector must validate DNS answers and each redirect hop, bind to public addresses, enforce same-origin scope, body/time/redirect limits and rate limits before release.

## Not implemented
- HTTP crawler / sitemap candidate fetcher.
- Google Ads Transparency Center integration.
- SERP/autocomplete provider.
- Paid keyword/traffic intelligence provider.
- Auction Insights adapter; use customer-account data only when supported by the current Ads query layer, otherwise manual export.
- Automated collection scheduling or persistent research-run storage.

## Validation
Unit tests cover evidence-plane separation, unsupported competitor KPI claims, URL guardrails, opportunity matrix and report provenance. Build/test results must be recorded from CI before this feature is considered release-ready.
