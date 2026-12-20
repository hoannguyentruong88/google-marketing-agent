import type { Confidence, EvidenceFinding, Opportunity } from "./types.js";

const confidenceRank: Record<Confidence, number> = { low: 0, medium: 1, high: 2 };

function conservativeConfidence(findings: EvidenceFinding[]): Confidence {
  return findings.reduce<Confidence>(
    (lowest, finding) => confidenceRank[finding.confidence] < confidenceRank[lowest] ? finding.confidence : lowest,
    "high",
  );
}

function normalizeDimension(value: string): string {
  return value.trim().toLowerCase().replace(/\\s+/g, " ");
}

function comparisonFingerprint(finding: EvidenceFinding): string | undefined {
  const comparison = finding.comparison;
  if (!comparison || comparison.dateRange.start > comparison.dateRange.end) return undefined;
  return JSON.stringify({
    intent: normalizeDimension(comparison.intent),
    market: normalizeDimension(comparison.market),
    device: comparison.device,
    dateRange: { start: comparison.dateRange.start, end: comparison.dateRange.end },
    measurement: normalizeDimension(comparison.measurement),
  });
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
    const comparison = supportingEvidence[0].comparison!;
    opportunities.push({
      title: `Review opportunity: ${category} (${comparisonKey})`,
      rationale: "Competitor and customer evidence share an explicit comparison key; this indicates a review candidate, not proof of a performance gap.",
      evidenceIds: supportingEvidence.map((item) => item.id),
      impactHypothesis: "Potential improvement area; impact is not quantified by public competitor data.",
      validationStep: "Verify source coverage and underlying definitions, then assess any gap only within the matched date range and segment.",
      confidence: conservativeConfidence(supportingEvidence),
    });
  }
  return opportunities;
}
