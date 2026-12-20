import type { LandingPageStructureAnalysis } from "./landing-page-analysis.js";
import { classifyCtaText, type CtaCategory } from "./messaging-analysis.js";
import { stripTrackingParamsFromUrl } from "./change-detection.js";
import { normalizePublicHttpUrl } from "./url-safety.js";

export interface CustomerGoogleAdsCreativeInput {
  campaignId: string;
  adGroupId: string;
  adId: string;
  headlines: string[];
  descriptions: string[];
  finalUrl: string;
}

export interface GoogleAdsLandingAlignmentReport {
  campaignId: string;
  adGroupId: string;
  adId: string;
  finalUrl: string;
  landingPageUrl: string;
  urlMatchesLandingPage: boolean;
  messageMatchScore: number;
  matchedTerms: string[];
  missingAdTermsOnPage: string[];
  adCtaCategories: CtaCategory[];
  landingPageCtaCategories: CtaCategory[];
  ctaCategoryAligned: boolean;
  publicCompetitorComparisonNotes: string[];
  recommendations: string[];
  evidenceIds?: string[];
  boundaryNotice: string;
  limitations: string[];
}

const BOUNDARY_NOTICE =
  "Google Ads messaging and landing-page alignment evaluates authorized customer Google Ads creatives only; competitor private Google Ads accounts, Quality Scores, bids, and spend are never accessed or inferred.";

const STOP_WORDS = new Set([
  "the", "and", "for", "with", "that", "this", "from", "your", "our", "are", "you", "now", "get", "see", "all",
]);

function tokenize(parts: string[]): Set<string> {
  const tokens = parts
    .join(" ")
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, " ")
    .split(/\s+/)
    .filter(t => t.length >= 3 && !STOP_WORDS.has(t));
  return new Set(tokens);
}

/**
 * Evaluates alignment between an authorized customer Google Ads creative and its target landing page,
 * optionally contrasting public competitor landing-page cues without claiming competitor Ads access.
 */
export function analyzeGoogleAdsLandingAlignment(input: {
  customerAd: CustomerGoogleAdsCreativeInput;
  customerLandingPage: LandingPageStructureAnalysis;
  publicCompetitorPages?: LandingPageStructureAnalysis[];
  evidenceIds?: string[];
}): GoogleAdsLandingAlignmentReport {
  if (!input || !input.customerAd || !input.customerLandingPage) {
    throw new Error("Both customerAd and customerLandingPage are required");
  }
  const ad = input.customerAd;
  if (!ad.adId?.trim() || !ad.campaignId?.trim() || !ad.adGroupId?.trim()) {
    throw new Error("Customer ad must include non-empty campaignId, adGroupId, and adId");
  }
  if (!Array.isArray(ad.headlines) || ad.headlines.length === 0) {
    throw new Error("Customer ad must include at least one headline");
  }

  const normalizedFinalUrl = normalizePublicHttpUrl(ad.finalUrl).href;
  const canonicalFinalUrl = stripTrackingParamsFromUrl(normalizedFinalUrl);
  const canonicalLandingUrl = stripTrackingParamsFromUrl(input.customerLandingPage.normalizedUrl);
  const urlMatchesLandingPage = canonicalFinalUrl === canonicalLandingUrl;

  const adTokens = tokenize([...ad.headlines, ...(ad.descriptions ?? [])]);
  const pageTokens = tokenize([
    input.customerLandingPage.title ?? "",
    ...input.customerLandingPage.headings.h1,
    ...input.customerLandingPage.headings.h2,
    ...input.customerLandingPage.ctaTexts,
  ]);

  const matchedTerms = [...adTokens].filter(t => pageTokens.has(t)).sort();
  const missingAdTermsOnPage = [...adTokens].filter(t => !pageTokens.has(t)).sort();
  const messageMatchScore = adTokens.size > 0
    ? Math.round((matchedTerms.length / adTokens.size) * 10_000) / 10_000
    : 0;

  const adCtaCategories = [...new Set([...ad.headlines, ...(ad.descriptions ?? [])].map(classifyCtaText).filter(c => c !== "other"))].sort();
  const landingPageCtaCategories = [...new Set(input.customerLandingPage.ctaTexts.map(classifyCtaText).filter(c => c !== "other"))].sort();
  const ctaCategoryAligned = adCtaCategories.length === 0 || adCtaCategories.some(c => landingPageCtaCategories.includes(c));

  const recommendations: string[] = [];
  if (!urlMatchesLandingPage) {
    recommendations.push(`Verify ad final URL (${normalizedFinalUrl}) matches the analyzed customer landing page (${input.customerLandingPage.normalizedUrl}).`);
  }
  if (messageMatchScore < 0.4) {
    recommendations.push(`Low headline-to-page message match (${messageMatchScore}); align H1/title copy with core customer ad terms (${missingAdTermsOnPage.slice(0, 5).join(", ")}).`);
  }
  if (!ctaCategoryAligned) {
    recommendations.push(`Customer ad CTA intent (${adCtaCategories.join(", ")}) is not mirrored in visible landing-page CTAs (${landingPageCtaCategories.join(", ") || "none"}).`);
  }

  const publicCompetitorComparisonNotes: string[] = [];
  if (Array.isArray(input.publicCompetitorPages) && input.publicCompetitorPages.length > 0) {
    const compWithForm = input.publicCompetitorPages.filter(p => p.forms.formCount > 0).length;
    const compWithPricing = input.publicCompetitorPages.filter(p => p.observedPageSections.hasPricingCue).length;
    if (input.customerLandingPage.forms.formCount === 0 && compWithForm > 0) {
      publicCompetitorComparisonNotes.push(`${compWithForm}/${input.publicCompetitorPages.length} public competitor landing page(s) include an inline form while the customer landing page does not.`);
    }
    if (!input.customerLandingPage.observedPageSections.hasPricingCue && compWithPricing > 0) {
      publicCompetitorComparisonNotes.push(`${compWithPricing}/${input.publicCompetitorPages.length} public competitor landing page(s) show pricing cues while the customer landing page does not.`);
    }
  }

  return {
    campaignId: ad.campaignId.trim(),
    adGroupId: ad.adGroupId.trim(),
    adId: ad.adId.trim(),
    finalUrl: normalizedFinalUrl,
    landingPageUrl: input.customerLandingPage.normalizedUrl,
    urlMatchesLandingPage,
    messageMatchScore,
    matchedTerms,
    missingAdTermsOnPage,
    adCtaCategories,
    landingPageCtaCategories,
    ctaCategoryAligned,
    publicCompetitorComparisonNotes,
    recommendations,
    ...(input.evidenceIds ? { evidenceIds: [...new Set(input.evidenceIds.filter(id => typeof id === "string" && id.trim().length > 0))].sort() } : {}),
    boundaryNotice: BOUNDARY_NOTICE,
    limitations: [
      BOUNDARY_NOTICE,
      "Message match is lexical token overlap on public HTML; validate conversion impact with controlled customer account experiments.",
    ],
  };
}
