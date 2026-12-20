---
name: competitor-intelligence
description: Research public competitor ads, websites, landing pages and visible tracking signals, then compare them with separately labelled customer-owned Google Ads, GA4, GSC and GTM data. Use for competitor research, PPC competitor analysis, ad creative research, landing-page comparison and marketing opportunity analysis.
---

# Competitor Intelligence V1.0

## Core boundary
Separate public competitor observations, customer-authorized Google account data, third-party estimates and analytical inference. Never imply access to a competitor's Ads account, GA4 property, Search Console property or private GTM workspace.

## Workflow
1. Confirm competitor domains, market and locale. Do not infer an entity from an ambiguous name.
2. Call `competitor_research` to validate scope. This currently prepares a research scope only; it does not crawl websites or retrieve ad-library data.
3. Gather public evidence only from accessible sources supplied or independently opened by the agent. Record exact URL, observation time, source plane and limitations.
4. If comparing against the user's account, use the existing customer tools: `get_campaign_performance`, `get_search_terms`, `run_gaql_query`, `ga4_custom_report`, `gsc_search_analytics`, `gtm_overview`, `gtm_list`, and `gtm_get`. These describe the authorized customer account/property, never the competitor.
5. Label provider keyword/search-volume/CPC/traffic values as `THIRD_PARTY_ESTIMATE`. If no provider is configured, do not invent metrics.
6. Use Auction Insights only as customer-account evidence when the supported Google Ads report fields are confirmed. Otherwise state unavailable and request a manual export.
7. Use `competitor_compare` with evidence records to build a cautious opportunity matrix; then `competitor_report` for Markdown or CSV output.
8. Explain unknowns, sampling/coverage limitations and how each hypothesis can be validated.

## Evidence labels
- `VERIFIED`: returned by an authoritative API; state exactly which account/property it describes.
- `PUBLIC_OBSERVATION`: directly observed public signal, not evidence of internal business performance.
- `THIRD_PARTY_ESTIMATE`: a provider estimate.
- `INFERENCE`: interpretation from observations.
- `UNKNOWN`: unavailable, ambiguous or unsupported.

## Interpretation rules
- A visible GTM-, G- or AW- identifier proves only that a string/request was observed. It reveals no private configuration.
- Public `gtm.js` is runtime output, not the private workspace.
- Event names in source do not prove firing, conversion import or bidding use.
- robots.txt is a crawler instruction, not a secret URL list or access control.
- Sitemap contents are not guaranteed to include every URL.
- Ads Transparency Center coverage is not guaranteed complete; state the observed coverage/date range.
- Auction Insights belongs to the connected customer's eligible auctions, not a competitor's account.
- GA4 and GSC describe only authorized customer properties; GSC query results may be limited.
- Autocomplete is a suggestion signal, not a representative survey.
- Never infer competitor spend, budget, CPA, ROAS, revenue, conversion rate or bid strategy from public signals.

## Safety
- V1.0 tools are read-only. No Google Ads, GA4, GSC or GTM write tool may be called.
- The current `competitor_research` tool validates input only; no automated HTTP fetching/crawling is enabled.
- Before any future fetcher is enabled, enforce DNS/IP validation on every resolved address and redirect, same-origin scope, response/time limits and concurrency limits.
- No auth bypass, cookies, CAPTCHA bypass, private endpoint probing, stealth automation or proxy rotation.
- Respect site terms, applicable law, rate limits and robots directives where applicable.

## Never
- Never present the customer's data as competitor data.
- Never promote inference or provider estimates to verified facts.
- Never report missing evidence as proof that something does not exist.
- Never make changes to Google accounts or customer websites.

## Output
1. Scope and methodology.
2. Competitors and market context.
3. Public ads/creative patterns (if evidence exists).
4. Landing-page and offer comparison.
5. Public tracking signals.
6. Separate customer Ads/GA4/GSC/GTM context (only if authorized).
7. Opportunity matrix with evidence, confidence, impact hypothesis and validation step.
8. Unknowns, limitations and source register.

Use Vietnamese for explanations unless asked otherwise.
