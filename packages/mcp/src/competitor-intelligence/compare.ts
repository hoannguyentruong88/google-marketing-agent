import type { Confidence, EvidenceFinding, EvidenceProvenance, Opportunity } from "./types.js";
import { validateEvidenceProvenance } from "./provenance-integrity.js";
import { stripTrackingParamsFromUrl } from "./change-detection.js";

const confidenceRank: Record<Confidence, number> = { low: 0, medium: 1, high: 2 };

function conservativeConfidence(findings: EvidenceFinding[]): Confidence {
  return findings.reduce<Confidence>(
    (lowest, finding) => confidenceRank[finding.confidence] < confidenceRank[lowest] ? finding.confidence : lowest,
    "high",
  );
}

function normalizeDimension(value: string): string {
  return value.trim().toLowerCase().replace(/\s+/g, " ");
}

function isValidDateOnly(value: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

function comparisonFingerprint(finding: EvidenceFinding): string | undefined {
  const comparison = finding.comparison;
  if (
    !comparison ||
    !isValidDateOnly(comparison.dateRange.start) ||
    !isValidDateOnly(comparison.dateRange.end) ||
    comparison.dateRange.start > comparison.dateRange.end
  ) return undefined;
  return JSON.stringify({
    intent: normalizeDimension(comparison.intent),
    market: normalizeDimension(comparison.market),
    device: comparison.device,
    dateRange: { start: comparison.dateRange.start, end: comparison.dateRange.end },
    measurement: normalizeDimension(comparison.measurement),
  });
}

function normalizedSourceUrl(url: string): string {
  return stripTrackingParamsFromUrl(url);
}

function sourceIdentity(finding: EvidenceFinding, normalizedProvenance?: EvidenceProvenance): string {
  const provenance = normalizedProvenance ?? finding.provenance;
  const isPublicPage = finding.sourcePlane === "PUBLIC_COMPETITOR" || provenance?.sourceType === "public_page";
  if (isPublicPage && finding.sourceUrl?.trim()) {
    return "url:" + normalizedSourceUrl(finding.sourceUrl);
  }
  const recordId = provenance?.sourceRecordId?.trim();
  if (recordId) return "record:" + provenance!.sourceType + ":" + recordId;
  if (finding.sourceUrl) return "url:" + normalizedSourceUrl(finding.sourceUrl);
  return "source:" + finding.sourceName.trim().toLowerCase() + ":" + finding.observedAt;
}

function selectConservativeSourceRepresentatives(findings: EvidenceFinding[]): EvidenceFinding[] {
  const representatives = new Map<string, EvidenceFinding>();
  for (const finding of findings) {
    const fingerprint = comparisonFingerprint(finding);
    if (!fingerprint) continue;
    let normalizedProvenance: EvidenceProvenance | undefined;
    if (finding.provenance !== undefined) {
      const validation = validateEvidenceProvenance(finding);
      if (validation.status === "INVALID") continue;
      normalizedProvenance = validation.normalized;
    }
    const groupKey = JSON.stringify([finding.category.trim().toLowerCase(), fingerprint]);
    const sourceEvidenceKey = JSON.stringify([groupKey, finding.scope, sourceIdentity(finding, normalizedProvenance)]);
    const existing = representatives.get(sourceEvidenceKey);
    if (
      !existing ||
      confidenceRank[finding.confidence] < confidenceRank[existing.confidence] ||
      (finding.confidence === existing.confidence && finding.id.localeCompare(existing.id) < 0)
    ) {
      representatives.set(sourceEvidenceKey, finding);
    }
  }
  return [...representatives.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([, finding]) => finding);
}

export function buildOpportunityMatrix(findings: EvidenceFinding[]): Opportunity[] {
  const groups = new Map<string, EvidenceFinding[]>();
  for (const finding of selectConservativeSourceRepresentatives(findings)) {
    const fingerprint = comparisonFingerprint(finding)!;
    const groupKey = JSON.stringify([finding.category.trim().toLowerCase(), fingerprint]);
    groups.set(groupKey, [...(groups.get(groupKey) ?? []), finding]);
  }

  const opportunities: Opportunity[] = [];
  for (const items of groups.values()) {
    const competitorEvidence = items.filter((item) => item.scope === "competitor");
    const customerEvidence = items.filter((item) => item.scope === "customer");
    if (!competitorEvidence.length || !customerEvidence.length) continue;

    const supportingEvidence = [...competitorEvidence, ...customerEvidence]
      .sort((left, right) => left.id.localeCompare(right.id));
    const category = supportingEvidence[0].category;
    const comparison = supportingEvidence[0].comparison!;
    opportunities.push({
      title: `Review opportunity: ${category} (${comparison.intent}; ${comparison.market}; ${comparison.device})`,
      rationale: "Competitor and customer evidence match on intent, market, device, date range and measurement definition; this is a review candidate, not proof of a performance gap.",
      evidenceIds: supportingEvidence.map((item) => item.id),
      impactHypothesis: "Potential improvement area; impact is not quantified by public competitor data.",
      validationStep: "Verify source coverage and underlying definitions, then assess any gap only within the matched date range and segment.",
      confidence: conservativeConfidence(supportingEvidence),
    });
  }
  return opportunities.sort((left, right) =>
    left.title.localeCompare(right.title) ||
    left.evidenceIds.join("\u0000").localeCompare(right.evidenceIds.join("\u0000"))
  );
}
