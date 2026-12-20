import type { Confidence, EvidenceFinding, Opportunity } from "./types.js";

const confidenceRank: Record<Confidence, number> = { low: 0, medium: 1, high: 2 };

function conservativeConfidence(findings: EvidenceFinding[]): Confidence {
  return findings.reduce<Confidence>(
    (lowest, finding) => confidenceRank[finding.confidence] < confidenceRank[lowest] ? finding.confidence : lowest,
    "high",
  );
}

function normalizeComparisonKey(value: string | undefined): string | undefined {
  const normalized = value?.trim().toLowerCase().replace(/\\s+/g, " ");
  return normalized || undefined;
}

export function buildOpportunityMatrix(findings: EvidenceFinding[]): Opportunity[] {
  const groups = new Map<string, EvidenceFinding[]>();
  for (const finding of findings) {
    const key = normalizeComparisonKey(finding.comparisonKey);
    // Category-only matches are too broad to establish a comparable gap.
    if (!key) continue;
    const groupKey = JSON.stringify([finding.category.trim().toLowerCase(), key]);
    groups.set(groupKey, [...(groups.get(groupKey) ?? []), finding]);
  }

  const opportunities: Opportunity[] = [];
  for (const items of groups.values()) {
    const competitorEvidence = items.filter((item) => item.scope === "competitor");
    const customerEvidence = items.filter((item) => item.scope === "customer");
    if (!competitorEvidence.length || !customerEvidence.length) continue;

    // Only evidence sharing an explicit comparison key is considered comparable.
    const supportingEvidence = [...competitorEvidence, ...customerEvidence];
    const category = supportingEvidence[0].category;
    const comparisonKey = normalizeComparisonKey(supportingEvidence[0].comparisonKey);
    opportunities.push({
      title: `Review opportunity: ${category} (${comparisonKey})`,
      rationale: "Competitor and customer evidence share an explicit comparison key; this indicates a review candidate, not proof of a performance gap.",
      evidenceIds: supportingEvidence.map((item) => item.id),
      impactHypothesis: "Potential improvement area; impact is not quantified by public competitor data.",
      validationStep: "Verify that the compared intent, market, device, date range and measurement definition align before assessing a gap.",
      confidence: conservativeConfidence(supportingEvidence),
    });
  }
  return opportunities;
}
