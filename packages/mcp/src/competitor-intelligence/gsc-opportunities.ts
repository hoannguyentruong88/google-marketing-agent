import type { LandingPageStructureAnalysis } from "./landing-page-analysis.js";
import { normalizePublicHttpUrl } from "./url-safety.js";

export interface CustomerGscRowInput {
  query: string;
  page: string;
  clicks: number;
  impressions: number;
  ctr: number;
  position: number;
}

export interface GscVisibilityOpportunity {
  type: "STRIKING_DISTANCE_RANK" | "HIGH_IMPRESSION_LOW_CTR" | "CONTENT_STRUCTURE_GAP";
  query: string;
  customerPage: string;
  impressions: number;
  clicks: number;
  ctr: number;
  position: number;
  rationale: string;
  competitorPublicCues: string[];
  validationStep: string;
}

export interface GscOpportunitiesReport {
  dateRange: { start: string; end: string };
  opportunities: GscVisibilityOpportunity[];
  evidenceIds?: string[];
  boundaryNotice: string;
  limitations: string[];
}

const BOUNDARY_NOTICE =
  "Search Console visibility analysis uses authorized customer GSC data only; competitor private GSC clicks, impressions, CTR, and average positions are never accessed or fabricated.";

function isValidDateOnly(value: string): boolean {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

/**
 * Identifies customer Search Console organic visibility and content opportunities,
 * optionally cross-referenced against public competitor landing-page structures.
 */
export function analyzeGscVisibilityOpportunities(input: {
  dateRange: { start: string; end: string };
  customerRows: CustomerGscRowInput[];
  customerLandingPages?: LandingPageStructureAnalysis[];
  publicCompetitorPages?: LandingPageStructureAnalysis[];
  minImpressions?: number;
  lowCtrThreshold?: number;
  evidenceIds?: string[];
}): GscOpportunitiesReport {
  if (!input || !input.dateRange || !isValidDateOnly(input.dateRange.start) || !isValidDateOnly(input.dateRange.end) || input.dateRange.start > input.dateRange.end) {
    throw new Error("A valid dateRange (YYYY-MM-DD, start <= end) is required for GSC analysis");
  }
  if (!Array.isArray(input.customerRows)) {
    throw new Error("customerRows must be an array");
  }

  const minImpressions = input.minImpressions ?? 100;
  const lowCtrThreshold = input.lowCtrThreshold ?? 0.025;
  if (typeof minImpressions !== "number" || !Number.isFinite(minImpressions) || minImpressions < 0) {
    throw new Error("minImpressions must be a finite non-negative number");
  }
  if (typeof lowCtrThreshold !== "number" || !Number.isFinite(lowCtrThreshold) || lowCtrThreshold < 0 || lowCtrThreshold > 1) {
    throw new Error("lowCtrThreshold must be a finite number in [0, 1]");
  }

  const customerPageByUrl = new Map((input.customerLandingPages ?? []).map(p => [p.normalizedUrl, p]));
  const compPages = input.publicCompetitorPages ?? [];
  const compHasFaq = compPages.some(p => p.observedPageSections.hasFaqCue);
  const compHasPricing = compPages.some(p => p.observedPageSections.hasPricingCue);

  const opportunities: GscVisibilityOpportunity[] = [];
  for (const row of input.customerRows) {
    if (
      !row || typeof row !== "object" ||
      typeof row.query !== "string" || !row.query.trim() ||
      typeof row.impressions !== "number" || !Number.isFinite(row.impressions) || row.impressions < 0 ||
      typeof row.clicks !== "number" || !Number.isFinite(row.clicks) || row.clicks < 0 ||
      row.clicks > row.impressions ||
      typeof row.ctr !== "number" || !Number.isFinite(row.ctr) || row.ctr < 0 || row.ctr > 1 ||
      typeof row.position !== "number" || !Number.isFinite(row.position) || row.position < 1
    ) {
      throw new Error(`Invalid customer GSC row for query "${row?.query ?? ""}"`);
    }
    const pageUrl = normalizePublicHttpUrl(row.page).href;
    if (row.impressions < minImpressions) continue;

    const custStruct = customerPageByUrl.get(pageUrl);
    const competitorPublicCues: string[] = [];
    if (custStruct && !custStruct.observedPageSections.hasFaqCue && compHasFaq) {
      competitorPublicCues.push("Analyzed competitor public page(s) include FAQ sections while customer page does not.");
    }
    if (custStruct && !custStruct.observedPageSections.hasPricingCue && compHasPricing) {
      competitorPublicCues.push("Analyzed competitor public page(s) surface pricing cues while customer page does not.");
    }

    if (row.position >= 4 && row.position <= 20) {
      opportunities.push({
        type: "STRIKING_DISTANCE_RANK",
        query: row.query.trim(),
        customerPage: pageUrl,
        impressions: row.impressions,
        clicks: row.clicks,
        ctr: row.ctr,
        position: row.position,
        rationale: `Customer query "${row.query.trim()}" averages position ${row.position} with ${row.impressions} impressions (${row.clicks} clicks) in ${input.dateRange.start}..${input.dateRange.end}.`,
        competitorPublicCues,
        validationStep: "Inspect query intent alignment, heading coverage, and internal links on the customer page and monitor GSC position/CTR over 28 days.",
      });
    } else if (row.position < 4 && row.ctr < lowCtrThreshold) {
      opportunities.push({
        type: "HIGH_IMPRESSION_LOW_CTR",
        query: row.query.trim(),
        customerPage: pageUrl,
        impressions: row.impressions,
        clicks: row.clicks,
        ctr: row.ctr,
        position: row.position,
        rationale: `Top-3 customer query "${row.query.trim()}" (pos ${row.position}) has low CTR (${(row.ctr * 100).toFixed(2)}%) across ${row.impressions} impressions.`,
        competitorPublicCues,
        validationStep: "Review customer title tag, meta description, and SERP snippet clarity against public competitor positioning.",
      });
    }

    if (competitorPublicCues.length > 0 && row.position > 4) {
      opportunities.push({
        type: "CONTENT_STRUCTURE_GAP",
        query: row.query.trim(),
        customerPage: pageUrl,
        impressions: row.impressions,
        clicks: row.clicks,
        ctr: row.ctr,
        position: row.position,
        rationale: `Customer page receiving ${row.impressions} GSC impressions for "${row.query.trim()}" lacks structural elements observed on public competitor pages.`,
        competitorPublicCues,
        validationStep: "Test adding the missing content section on the customer page and track customer GSC clicks and impressions.",
      });
    }
  }

  opportunities.sort((a, b) =>
    b.impressions - a.impressions ||
    a.query.localeCompare(b.query) ||
    a.type.localeCompare(b.type),
  );

  return {
    dateRange: { ...input.dateRange },
    opportunities,
    ...(input.evidenceIds ? { evidenceIds: [...new Set(input.evidenceIds.filter(id => typeof id === "string" && id.trim().length > 0))].sort() } : {}),
    boundaryNotice: BOUNDARY_NOTICE,
    limitations: [
      BOUNDARY_NOTICE,
      "GSC API exports may be sampled or row-limited; competitor organic traffic and rankings are not available from GSC.",
    ],
  };
}
