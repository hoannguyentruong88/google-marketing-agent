import type { Confidence, EvidenceFinding, Opportunity } from "./types.js";

const confidenceRank: Record<Confidence, number> = { low: 0, medium: 1, high: 2 };

function conservativeConfidence(findings: EvidenceFinding[]): Confidence {
  return findings.reduce<Confidence>(
    (lowest, finding) => confidenceRank[finding.confidence] < confidenceRank[lowest] ? finding.confidence : lowest,
    "high",
  );
}

export function buildOpportunityMatrix(findings: EvidenceFinding[]): Opportunity[] {
  const groups = new Map<string, EvidenceFinding[]>();
  for (const finding of findings) {
    groups.set(finding.category, [...(groups.get(finding.category) ?? []), finding]);
  }

  const opportunities: Opportunity[] = [];
  for (const [category, items] of groups) {
    const competitorEvidence = items.filter((item) => item.scope === "competitor");
    const customerEvidence = items.filter((item) => item.scope === "customer");
    if (!competitorEvidence.length || !customerEvidence.length) continue;

    // An opportunity depends on both evidence planes; its confidence must not
    // exceed the weakest supporting finding. Market-only findings are excluded.
    const supportingEvidence = [...competitorEvidence, ...customerEvidence];
    opportunities.push({
      title: `Review opportunity: ${category}`,
      rationale: "Public competitor evidence and customer-owned account evidence coexist in this category; validate the gap before acting.",
      evidenceIds: supportingEvidence.map((item) => item.id),
      impactHypothesis: "Potential improvement area; impact is not quantified by public competitor data.",
      validationStep: "Inspect the underlying customer account/property data and run a controlled validation.",
      confidence: conservativeConfidence(supportingEvidence),
    });
  }
  return opportunities;
}
