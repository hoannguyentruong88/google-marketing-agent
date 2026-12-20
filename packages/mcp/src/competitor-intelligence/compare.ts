import type { EvidenceFinding, Opportunity } from "./types.js";
export function buildOpportunityMatrix(findings: EvidenceFinding[]): Opportunity[] {
  const groups = new Map<string, EvidenceFinding[]>();
  for (const f of findings) groups.set(f.category, [...(groups.get(f.category) ?? []), f]);
  const out: Opportunity[] = [];
  for (const [category, items] of groups) {
    const comp = items.filter((x) => x.scope === "competitor");
    const customer = items.filter((x) => x.scope === "customer");
    if (!comp.length || !customer.length) continue;
    const confidence = items.some((x) => x.confidence === "high") ? "high" : items.some((x) => x.confidence === "medium") ? "medium" : "low";
    out.push({ title: `Review opportunity: ${category}`, rationale: "Public competitor evidence and customer-owned account evidence coexist in this category; validate the gap before acting.", evidenceIds: items.map((x) => x.id), impactHypothesis: "Potential improvement area; impact is not quantified by public competitor data.", validationStep: "Inspect the underlying customer account/property data and run a controlled validation.", confidence });
  }
  return out;
}