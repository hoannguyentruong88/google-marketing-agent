import { createHash } from "node:crypto";
import { normalizePublicHttpUrl } from "./url-safety.js";
import { parseStrictIsoTimestamp } from "./provenance-integrity.js";
import { createFinding } from "./evidence.js";
import type { EvidenceFinding } from "./types.js";

export type TrackingVendor =
  | "google_tag_manager"
  | "google_analytics_4"
  | "google_ads_tag"
  | "google_consent_mode"
  | "meta_pixel"
  | "linkedin_insight"
  | "hubspot"
  | "segment"
  | "onetrust_cmp"
  | "cookiebot_cmp";

export interface ObservedTrackingTechnology {
  vendor: TrackingVendor;
  category: "tag_manager" | "analytics" | "advertising" | "consent" | "marketing_automation";
  identifiers: string[];
  evidenceSnippet: string;
}

export interface PublicTrackingObservationReport {
  snapshotId: string;
  normalizedUrl: string;
  observedAt: string;
  rawHtmlSha256: string;
  detectedTechnologies: ObservedTrackingTechnology[];
  hasGoogleMarketingStack: boolean;
  hasObservedConsentSignal: boolean;
  limitations: string[];
}

function uniqueMatches(html: string, regex: RegExp): string[] {
  const results = new Set<string>();
  let match: RegExpExecArray | null;
  while ((match = regex.exec(html)) !== null) {
    if (match[0]) results.add(match[0]);
  }
  return [...results].sort((a, b) => a.localeCompare(b));
}

/**
 * Passively inspects public HTML markup for observable client-side tracking technology cues.
 * Never claims access to competitor private GA4, GTM, Google Ads, or server-side tracking configurations.
 */
export function observePublicTrackingTechnologies(input: {
  snapshotId: string;
  url: string;
  observedAt: string;
  html: string;
}): PublicTrackingObservationReport {
  if (!input || typeof input !== "object") {
    throw new Error("Tracking observation input must be an object");
  }
  if (typeof input.snapshotId !== "string" || !input.snapshotId.trim()) {
    throw new Error("snapshotId must be a non-empty string");
  }
  const normalizedUrl = normalizePublicHttpUrl(input.url).href;
  const parsedTime = parseStrictIsoTimestamp(input.observedAt);
  if (!parsedTime.ok) {
    throw new Error(`Invalid observedAt timestamp: ${parsedTime.reason}`);
  }
  if (typeof input.html !== "string") {
    throw new Error("HTML input must be a string");
  }

  const html = input.html;
  const detected: ObservedTrackingTechnology[] = [];

  const gtmIds = uniqueMatches(html, /\bGTM-[A-Z0-9]{4,12}\b/g);
  if (gtmIds.length > 0 || /googletagmanager\.com\/gtm\.js/i.test(html)) {
    detected.push({
      vendor: "google_tag_manager",
      category: "tag_manager",
      identifiers: gtmIds,
      evidenceSnippet: gtmIds.length > 0 ? `Observed GTM container ID(s): ${gtmIds.join(", ")}` : "Observed googletagmanager.com/gtm.js reference",
    });
  }

  const ga4Ids = uniqueMatches(html, /\bG-[A-Z0-9]{6,14}\b/g);
  if (ga4Ids.length > 0 || /googletagmanager\.com\/gtag\/js\?[^"']*id=G-/i.test(html)) {
    detected.push({
      vendor: "google_analytics_4",
      category: "analytics",
      identifiers: ga4Ids,
      evidenceSnippet: ga4Ids.length > 0 ? `Observed GA4 measurement ID(s): ${ga4Ids.join(", ")}` : "Observed gtag/js GA4 reference",
    });
  }

  const adsIds = uniqueMatches(html, /\bAW-[0-9]{7,12}\b/g);
  if (adsIds.length > 0 || /googleadservices\.com\/pagead\/conversion/i.test(html)) {
    detected.push({
      vendor: "google_ads_tag",
      category: "advertising",
      identifiers: adsIds,
      evidenceSnippet: adsIds.length > 0 ? `Observed Google Ads tag ID(s): ${adsIds.join(", ")}` : "Observed googleadservices.com tag reference",
    });
  }

  if (/gtag\s*\(\s*['"]consent['"]/i.test(html) || /\bad_user_data\b|\bad_personalization\b/i.test(html)) {
    detected.push({
      vendor: "google_consent_mode",
      category: "consent",
      identifiers: [],
      evidenceSnippet: "Observed Google Consent Mode API/parameter cues in public markup",
    });
  }

  if (/connect\.facebook\.net\/[^"']*fbevents\.js|\bfbq\s*\(\s*['"]init['"]/i.test(html)) {
    detected.push({
      vendor: "meta_pixel",
      category: "advertising",
      identifiers: [],
      evidenceSnippet: "Observed Meta Pixel script/init cue in public markup",
    });
  }

  if (/snap\.licdn\.com\/li\.lms-analytics|_linkedin_partner_id/i.test(html)) {
    detected.push({
      vendor: "linkedin_insight",
      category: "advertising",
      identifiers: [],
      evidenceSnippet: "Observed LinkedIn Insight Tag cue in public markup",
    });
  }

  if (/js\.hs-scripts\.com\/|hs-script-loader/i.test(html)) {
    detected.push({
      vendor: "hubspot",
      category: "marketing_automation",
      identifiers: [],
      evidenceSnippet: "Observed HubSpot script reference in public markup",
    });
  }

  if (/cdn\.segment\.com\/analytics\.js/i.test(html)) {
    detected.push({
      vendor: "segment",
      category: "analytics",
      identifiers: [],
      evidenceSnippet: "Observed Segment analytics.js reference in public markup",
    });
  }

  if (/cdn\.cookielaw\.org|onetrust/i.test(html)) {
    detected.push({
      vendor: "onetrust_cmp",
      category: "consent",
      identifiers: [],
      evidenceSnippet: "Observed OneTrust CMP reference in public markup",
    });
  }

  if (/consent\.cookiebot\.com/i.test(html)) {
    detected.push({
      vendor: "cookiebot_cmp",
      category: "consent",
      identifiers: [],
      evidenceSnippet: "Observed Cookiebot CMP reference in public markup",
    });
  }

  detected.sort((a, b) => a.vendor.localeCompare(b.vendor));
  const rawHtmlSha256 = createHash("sha256").update(html, "utf8").digest("hex");

  return {
    snapshotId: input.snapshotId.trim(),
    normalizedUrl,
    observedAt: parsedTime.iso,
    rawHtmlSha256,
    detectedTechnologies: detected,
    hasGoogleMarketingStack: detected.some(
      t => t.vendor === "google_tag_manager" || t.vendor === "google_analytics_4" || t.vendor === "google_ads_tag",
    ),
    hasObservedConsentSignal: detected.some(t => t.category === "consent"),
    limitations: [
      "Public markup observation detects client-side tag cues only; absence of a tag is not proof that tracking or server-side tagging is absent.",
      "No access to competitor private Google Ads, GA4, GTM, or GSC accounts is claimed or performed.",
    ],
  };
}

export function trackingObservationToFinding(
  report: PublicTrackingObservationReport,
  findingId: string,
  sourceName = "Competitor public HTML markup",
): EvidenceFinding<PublicTrackingObservationReport> {
  const vendors = report.detectedTechnologies.map(t => t.vendor).join(", ") || "none observed";
  return createFinding({
    id: findingId,
    category: "public-tracking",
    claim: `Public tracking markup observation detected: ${vendors}`,
    value: report,
    sourcePlane: "PUBLIC_COMPETITOR",
    evidenceClass: "PUBLIC_OBSERVATION",
    sourceName,
    sourceUrl: report.normalizedUrl,
    observedAt: new Date(report.observedAt),
    scope: "competitor",
    confidence: "medium",
    provenance: {
      sourceRecordId: `pub-track:${report.snapshotId}:${report.rawHtmlSha256.slice(0, 16)}`,
      sourceType: "public_page",
      collectedAt: report.observedAt,
      coverageStatus: "complete",
    },
    limitations: report.limitations,
  });
}
