import { normalizePublicHttpUrl } from "./url-safety.js";
import { parseStrictIsoTimestamp } from "./provenance-integrity.js";
import { extractPublicPageMetadata, fingerprintPublicPageSnapshot } from "./change-detection.js";
import { createFinding } from "./evidence.js";
import type { EvidenceFinding } from "./types.js";

export interface LandingPageAnalysisInput {
  snapshotId: string;
  url: string;
  observedAt: string;
  html: string;
}

export interface LandingPageStructureAnalysis {
  snapshotId: string;
  normalizedUrl: string;
  observedAt: string;
  meaningfulContentSha256: string;
  title: string | null;
  hasMetaDescription: boolean;
  hasCanonical: boolean;
  headings: {
    h1: string[];
    h2: string[];
    h3: string[];
    hasSingleH1: boolean;
  };
  forms: {
    formCount: number;
    inputCount: number;
    hasEmailField: boolean;
    hasLeadOrDemoCue: boolean;
  };
  links: {
    internalCount: number;
    externalCount: number;
  };
  media: {
    imageCount: number;
    imagesMissingAltCount: number;
  };
  ctaTexts: string[];
  wordCount: number;
  observedPageSections: {
    hasPricingCue: boolean;
    hasFaqCue: boolean;
    hasTestimonialOrSocialProofCue: boolean;
    hasSecurityOrComplianceCue: boolean;
  };
  limitations: string[];
}

function extractLevelHeadings(html: string, level: 1 | 2 | 3): string[] {
  const clean = html
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ");
  const regex = new RegExp(`<h${level}\\b[^>]*>([\\s\\S]*?)<\\/h${level}>`, "gi");
  const results: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = regex.exec(clean)) !== null) {
    const text = match[1].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
    if (text) results.push(text);
  }
  return results;
}

/**
 * Analyzes the public HTML structure of a landing page deterministically without executing scripts.
 */
export function analyzeLandingPageStructure(input: LandingPageAnalysisInput): LandingPageStructureAnalysis {
  if (!input || typeof input !== "object") {
    throw new Error("Landing page analysis input must be an object");
  }
  const normalizedUrlObj = normalizePublicHttpUrl(input.url);
  const parsedTime = parseStrictIsoTimestamp(input.observedAt);
  if (!parsedTime.ok) {
    throw new Error(`Invalid observedAt timestamp: ${parsedTime.reason}`);
  }
  const fp = fingerprintPublicPageSnapshot(input);
  const meta = extractPublicPageMetadata(input.html);
  const cleanHtml = input.html
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ");

  const h1 = extractLevelHeadings(cleanHtml, 1);
  const h2 = extractLevelHeadings(cleanHtml, 2);
  const h3 = extractLevelHeadings(cleanHtml, 3);

  const formMatches = cleanHtml.match(/<form\b[^>]*>/gi) ?? [];
  const inputMatches = cleanHtml.match(/<(?:input|textarea|select)\b[^>]*>/gi) ?? [];
  const hasEmailField = /<input\b[^>]*type\s*=\s*["']?email["']?[^>]*>/i.test(cleanHtml) ||
    /<input\b[^>]*name\s*=\s*["'][^"']*email[^"']*["'][^>]*>/i.test(cleanHtml);
  const hasLeadOrDemoCue = /\b(book a demo|request demo|get started|contact sales|free trial|schedule)\b/i.test(meta.visibleText);

  let internalCount = 0;
  let externalCount = 0;
  const hrefRegex = /<a\b[^>]*href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/gi;
  let aMatch: RegExpExecArray | null;
  while ((aMatch = hrefRegex.exec(cleanHtml)) !== null) {
    const rawHref = (aMatch[1] ?? aMatch[2] ?? aMatch[3] ?? "").trim();
    if (!rawHref || rawHref.startsWith("#") || rawHref.startsWith("mailto:") || rawHref.startsWith("tel:") || rawHref.startsWith("javascript:")) {
      continue;
    }
    try {
      const resolved = new URL(rawHref, normalizedUrlObj.origin);
      if (resolved.hostname.toLowerCase() === normalizedUrlObj.hostname.toLowerCase()) {
        internalCount++;
      } else {
        externalCount++;
      }
    } catch {
      // Ignore malformed relative hrefs in untrusted markup.
    }
  }

  const imgTags = cleanHtml.match(/<img\b[^>]*>/gi) ?? [];
  const imagesMissingAltCount = imgTags.filter(tag => !/\balt\s*=\s*(?:"[^"]+"|'[^']+')/i.test(tag)).length;

  const words = meta.visibleText ? meta.visibleText.split(/\s+/).filter(Boolean) : [];
  const lowerVisible = meta.visibleText.toLowerCase();

  return {
    snapshotId: fp.snapshotId,
    normalizedUrl: fp.normalizedUrl,
    observedAt: fp.observedAt,
    meaningfulContentSha256: fp.meaningfulContentSha256,
    title: meta.title,
    hasMetaDescription: meta.metaDescription !== null,
    hasCanonical: meta.canonicalUrl !== null,
    headings: {
      h1,
      h2,
      h3,
      hasSingleH1: h1.length === 1,
    },
    forms: {
      formCount: formMatches.length,
      inputCount: inputMatches.length,
      hasEmailField,
      hasLeadOrDemoCue,
    },
    links: {
      internalCount,
      externalCount,
    },
    media: {
      imageCount: imgTags.length,
      imagesMissingAltCount,
    },
    ctaTexts: meta.ctaTexts,
    wordCount: words.length,
    observedPageSections: {
      hasPricingCue: /\b(pricing|plans|per month|\/mo|enterprise plan|free plan)\b/i.test(lowerVisible),
      hasFaqCue: /\b(faq|frequently asked questions)\b/i.test(lowerVisible),
      hasTestimonialOrSocialProofCue: /\b(testimonial|case stud|trusted by|customers say|reviews)\b/i.test(lowerVisible),
      hasSecurityOrComplianceCue: /\b(soc\s*2|iso\s*27001|gdpr|hipaa|security|encryption)\b/i.test(lowerVisible),
    },
    limitations: [
      "Structural analysis reflects static public HTML only; client-side rendered elements and private conversion rates are not observed.",
      "Section cues indicate public text mentions only and do not verify third-party certifications or customer claims.",
    ],
  };
}

/**
 * Converts a landing-page structural analysis into a compliant PUBLIC_OBSERVATION EvidenceFinding.
 */
export function landingPageAnalysisToFinding(
  analysis: LandingPageStructureAnalysis,
  findingId: string,
  sourceName = "Competitor public landing page",
): EvidenceFinding<LandingPageStructureAnalysis> {
  return createFinding({
    id: findingId,
    category: "landing-page-structure",
    claim: `Observed landing page structure (${analysis.headings.h1.length} H1, ${analysis.forms.formCount} form(s), ${analysis.ctaTexts.length} CTA text(s), ${analysis.wordCount} words)`,
    value: analysis,
    sourcePlane: "PUBLIC_COMPETITOR",
    evidenceClass: "PUBLIC_OBSERVATION",
    sourceName,
    sourceUrl: analysis.normalizedUrl,
    observedAt: new Date(analysis.observedAt),
    scope: "competitor",
    confidence: "medium",
    provenance: {
      sourceRecordId: `lp-struct:${analysis.snapshotId}:${analysis.meaningfulContentSha256.slice(0, 16)}`,
      sourceType: "public_page",
      collectedAt: analysis.observedAt,
      coverageStatus: "complete",
    },
    limitations: analysis.limitations,
  });
}
