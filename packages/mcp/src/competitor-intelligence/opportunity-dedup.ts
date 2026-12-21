import type { Confidence, EvidenceFinding, Opportunity } from "./types.js";
import { getCanonicalSourceIdentity } from "./cross-source-consistency.js";
import {
  prioritizeOpportunitiesWithEvidence,
  type PrioritizedOpportunity,
  type PrioritizeOpportunitiesOptions,
} from "./opportunity-prioritization.js";

export interface DeduplicatedOpportunity {
  canonical: Opportunity;
  mergedDuplicateCount: number;
  mergedTitles: string[];
  canonicalSourceIdentities: string[];
}

export interface DeduplicatedPrioritizationResult {
  deduplicatedCount: number;
  removedDuplicateCount: number;
  deduplicatedOpportunities: DeduplicatedOpportunity[];
  prioritized: PrioritizedOpportunity[];
}

const CONFIDENCE_RANK: Record<Confidence, number> = { low: 0, medium: 1, high: 2 };

function normalizeTitle(title: string): string {
  return title.trim().toLowerCase().replace(/\s+/g, " ");
}

function extractOpportunityScopeSignature(
  opp: Opportunity,
  findingById: Map<string, EvidenceFinding>,
): string {
  const scopes = new Set<string>();
  for (const id of opp.evidenceIds) {
    const f = findingById.get(id);
    if (!f) continue;
    const category = f.category.trim().toLowerCase().replace(/\s+/g, " ");
    const c = f.comparison;
    const compKey = c
      ? [
          c.intent.trim().toLowerCase().replace(/\s+/g, " "),
          c.market.trim().toLowerCase().replace(/\s+/g, " "),
          c.device,
          c.dateRange.start,
          c.dateRange.end,
          c.measurement.trim().toLowerCase().replace(/\s+/g, " "),
        ].join("/")
      : "no-comparison";
    scopes.add(`${category}|${compKey}`);
  }
  return [...scopes].sort((a, b) => a.localeCompare(b)).join(";");
}

/**
 * Deduplicates overlapping opportunities that share identical canonical supporting source-identity
 * sets AND identical category/comparison scope (or normalized title when unlinked), preserving
 * conservative confidence and all supporting evidence IDs without collapsing distinct categories.
 */
export function deduplicateOpportunities(
  opportunities: Opportunity[],
  findings: EvidenceFinding[],
): DeduplicatedOpportunity[] {
  if (!Array.isArray(opportunities)) throw new Error("Opportunities must be an array");
  if (!Array.isArray(findings)) throw new Error("Findings must be an array");

  const findingById = new Map(findings.map(f => [f.id, f]));
  const buckets = new Map<string, {
    items: Opportunity[];
    sourceIdentities: string[];
  }>();

  for (const opp of opportunities) {
    const sourceIdentities = [...new Set(
      opp.evidenceIds.map(id => {
        const found = findingById.get(id);
        return found ? getCanonicalSourceIdentity(found) : `missing:${id}`;
      }),
    )].sort((a, b) => a.localeCompare(b));

    const scopeSignature = extractOpportunityScopeSignature(opp, findingById);
    const dedupKey = sourceIdentities.length > 0
      ? `scope:${scopeSignature || normalizeTitle(opp.title)}::sources:${sourceIdentities.join("|")}`
      : `title:${normalizeTitle(opp.title)}`;

    const existing = buckets.get(dedupKey);
    if (!existing) {
      buckets.set(dedupKey, { items: [opp], sourceIdentities });
    } else {
      existing.items.push(opp);
    }
  }

  const result: DeduplicatedOpportunity[] = [];
  for (const bucket of buckets.values()) {
    const sortedItems = [...bucket.items].sort((a, b) =>
      CONFIDENCE_RANK[a.confidence] - CONFIDENCE_RANK[b.confidence] ||
      a.title.localeCompare(b.title) ||
      a.evidenceIds.join("\u0000").localeCompare(b.evidenceIds.join("\u0000")),
    );
    const conservative = sortedItems[0];
    const mergedEvidenceIds = [...new Set(sortedItems.flatMap(i => i.evidenceIds))].sort((a, b) => a.localeCompare(b));
    const mergedTitles = [...new Set(sortedItems.map(i => i.title))].sort((a, b) => a.localeCompare(b));

    result.push({
      canonical: {
        ...conservative,
        evidenceIds: mergedEvidenceIds,
      },
      mergedDuplicateCount: Math.max(0, sortedItems.length - 1),
      mergedTitles,
      canonicalSourceIdentities: bucket.sourceIdentities,
    });
  }

  return result.sort((a, b) =>
    a.canonical.title.localeCompare(b.canonical.title) ||
    a.canonical.evidenceIds.join("\u0000").localeCompare(b.canonical.evidenceIds.join("\u0000")),
  );
}

/**
 * Deduplicates overlapping opportunities and ranks them deterministically with calibrated evidence explanations.
 */
export function deduplicateAndPrioritizeOpportunities(
  opportunities: Opportunity[],
  findings: EvidenceFinding[],
  options: PrioritizeOpportunitiesOptions,
): DeduplicatedPrioritizationResult {
  const deduplicatedOpportunities = deduplicateOpportunities(opportunities, findings);
  const prioritized = prioritizeOpportunitiesWithEvidence(
    deduplicatedOpportunities.map(d => d.canonical),
    findings,
    options,
  );
  return {
    deduplicatedCount: deduplicatedOpportunities.length,
    removedDuplicateCount: opportunities.length - deduplicatedOpportunities.length,
    deduplicatedOpportunities,
    prioritized,
  };
}
