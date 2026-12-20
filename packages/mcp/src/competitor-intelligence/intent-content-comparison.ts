import type { LandingPageStructureAnalysis } from "./landing-page-analysis.js";

export interface IntentContentComparisonInput {
  intent: string;
  market: string;
  device: "desktop" | "mobile" | "tablet" | "all";
  customerPage: LandingPageStructureAnalysis;
  competitorPages: LandingPageStructureAnalysis[];
}

export interface StructuralGapItem {
  dimension: "pricing_cue" | "faq_cue" | "social_proof_cue" | "security_cue" | "lead_form" | "meta_description" | "single_h1";
  customerHas: boolean;
  competitorCountWithCue: number;
  totalCompetitors: number;
  observation: string;
}

export interface IntentContentComparisonReport {
  intent: string;
  market: string;
  device: "desktop" | "mobile" | "tablet" | "all";
  customerUrl: string;
  competitorUrls: string[];
  sharedHeadingTopics: string[];
  competitorOnlyTopics: string[];
  customerOnlyTopics: string[];
  structuralGaps: StructuralGapItem[];
  wordCountComparison: {
    customerWords: number;
    competitorMedianWords: number | null;
  };
  limitations: string[];
}

const STOP_WORDS = new Set([
  "the", "and", "for", "with", "that", "this", "from", "your", "our", "are", "you", "how",
  "why", "what", "into", "more", "best", "top", "all", "can", "get", "now", "new",
]);

function extractTopicTokens(analysis: LandingPageStructureAnalysis): Set<string> {
  const raw = [
    analysis.title ?? "",
    ...analysis.headings.h1,
    ...analysis.headings.h2,
    ...analysis.headings.h3,
  ].join(" ");
  const tokens = raw
    .toLowerCase()
    .replace(/[^a-z0-9\s-]/g, " ")
    .split(/\s+/)
    .filter(token => token.length >= 3 && !STOP_WORDS.has(token));
  return new Set(tokens);
}

function median(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : Math.round(((sorted[mid - 1] + sorted[mid]) / 2) * 100) / 100;
}

/**
 * Compares customer and competitor public landing-page content structure for an explicit
 * search intent, market, and device segment without fabricating search rank or traffic.
 */
export function compareIntentAndContentStructure(
  input: IntentContentComparisonInput,
): IntentContentComparisonReport {
  if (!input || typeof input !== "object") {
    throw new Error("Intent content comparison input must be an object");
  }
  if (typeof input.intent !== "string" || !input.intent.trim()) {
    throw new Error("Comparison intent must be a non-empty string");
  }
  if (typeof input.market !== "string" || !input.market.trim()) {
    throw new Error("Comparison market must be a non-empty string");
  }
  if (!Array.isArray(input.competitorPages) || input.competitorPages.length === 0) {
    throw new Error("At least one competitor page analysis is required");
  }

  const customerTopics = extractTopicTokens(input.customerPage);
  const competitorTopicCounts = new Map<string, number>();
  for (const page of input.competitorPages) {
    for (const token of extractTopicTokens(page)) {
      competitorTopicCounts.set(token, (competitorTopicCounts.get(token) ?? 0) + 1);
    }
  }
  const competitorTopics = new Set(competitorTopicCounts.keys());

  const sharedHeadingTopics = [...customerTopics].filter(t => competitorTopics.has(t)).sort();
  const competitorOnlyTopics = [...competitorTopics].filter(t => !customerTopics.has(t)).sort();
  const customerOnlyTopics = [...customerTopics].filter(t => !competitorTopics.has(t)).sort();

  const totalCompetitors = input.competitorPages.length;
  const countWith = (predicate: (p: LandingPageStructureAnalysis) => boolean) =>
    input.competitorPages.filter(predicate).length;

  const checks: Array<{
    dimension: StructuralGapItem["dimension"];
    customerHas: boolean;
    competitorCount: number;
    label: string;
  }> = [
    { dimension: "pricing_cue", customerHas: input.customerPage.observedPageSections.hasPricingCue, competitorCount: countWith(p => p.observedPageSections.hasPricingCue), label: "pricing section cue" },
    { dimension: "faq_cue", customerHas: input.customerPage.observedPageSections.hasFaqCue, competitorCount: countWith(p => p.observedPageSections.hasFaqCue), label: "FAQ section cue" },
    { dimension: "social_proof_cue", customerHas: input.customerPage.observedPageSections.hasTestimonialOrSocialProofCue, competitorCount: countWith(p => p.observedPageSections.hasTestimonialOrSocialProofCue), label: "social proof/testimonial cue" },
    { dimension: "security_cue", customerHas: input.customerPage.observedPageSections.hasSecurityOrComplianceCue, competitorCount: countWith(p => p.observedPageSections.hasSecurityOrComplianceCue), label: "security/compliance cue" },
    { dimension: "lead_form", customerHas: input.customerPage.forms.formCount > 0, competitorCount: countWith(p => p.forms.formCount > 0), label: "inline lead/contact form" },
    { dimension: "meta_description", customerHas: input.customerPage.hasMetaDescription, competitorCount: countWith(p => p.hasMetaDescription), label: "meta description" },
    { dimension: "single_h1", customerHas: input.customerPage.headings.hasSingleH1, competitorCount: countWith(p => p.headings.hasSingleH1), label: "single H1 heading structure" },
  ];

  const structuralGaps: StructuralGapItem[] = checks
    .filter(c => !c.customerHas && c.competitorCount > 0)
    .map(c => ({
      dimension: c.dimension,
      customerHas: c.customerHas,
      competitorCountWithCue: c.competitorCount,
      totalCompetitors,
      observation: `${c.competitorCount}/${totalCompetitors} analyzed competitor page(s) exhibit ${c.label}, while the customer page does not.`,
    }));

  return {
    intent: input.intent.trim(),
    market: input.market.trim(),
    device: input.device,
    customerUrl: input.customerPage.normalizedUrl,
    competitorUrls: input.competitorPages.map(p => p.normalizedUrl).sort((a, b) => a.localeCompare(b)),
    sharedHeadingTopics,
    competitorOnlyTopics,
    customerOnlyTopics,
    structuralGaps,
    wordCountComparison: {
      customerWords: input.customerPage.wordCount,
      competitorMedianWords: median(input.competitorPages.map(p => p.wordCount)),
    },
    limitations: [
      "Content structure comparison reflects observed HTML headings and section cues only; it does not measure organic rankings, search volume, or competitor conversion performance.",
    ],
  };
}
