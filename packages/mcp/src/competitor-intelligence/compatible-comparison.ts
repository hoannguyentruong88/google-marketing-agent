import type { Confidence, EvidenceFinding } from "./types.js";
import { assertEvidencePolicy } from "./evidence.js";
import { parseStrictIsoTimestamp, validateEvidenceProvenance } from "./provenance-integrity.js";
import { calibrateEvidenceConfidence } from "./confidence-calibration.js";
import { evaluateCrossSourceConsistency, getCanonicalSourceIdentity } from "./cross-source-consistency.js";

export interface CompatibleComparisonPair {
  comparisonKey: string;
  category: string;
  intent: string;
  market: string;
  device: "desktop" | "mobile" | "tablet" | "all";
  dateRange: { start: string; end: string };
  measurement: string;
  customerEvidenceIds: string[];
  competitorEvidenceIds: string[];
  calibratedConfidence: Confidence;
  customerIndependentSources: number;
  competitorIndependentSources: number;
  summary: string;
  limitations: string[];
}

export interface RejectedComparisonRecord {
  findingId: string;
  reason: string;
}

export interface CustomerVsCompetitorComparisonReport {
  referenceTime: string;
  compatibleComparisons: CompatibleComparisonPair[];
  rejectedFindings: RejectedComparisonRecord[];
  boundaryNotice: string;
  limitations: string[];
}

const BOUNDARY_NOTICE =
  "Customer-versus-competitor comparison matches strictly compatible dimensions (category, intent, market, device, dateRange, measurement) across separated source planes. Competitor private Google Ads, GA4, GTM, and GSC data are never accessed or fabricated.";

function norm(value: string): string {
  return value.trim().toLowerCase().replace(/\s+/g, " ");
}

function isValidDateOnly(value: string): boolean {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

/**
 * Compares customer and competitor evidence ONLY when source planes, scopes, provenance,
 * and explicit comparison dimensions are strictly compatible.
 */
export function compareCustomerVsCompetitorCompatible(
  findings: EvidenceFinding[],
  referenceTime: string,
): CustomerVsCompetitorComparisonReport {
  if (!Array.isArray(findings)) {
    throw new Error("Findings must be an array");
  }
  const parsedRefTime = parseStrictIsoTimestamp(referenceTime);
  if (!parsedRefTime.ok) {
    throw new Error(`Invalid referenceTime timestamp: ${parsedRefTime.reason}`);
  }

  const rejectedFindings: RejectedComparisonRecord[] = [];
  const buckets = new Map<string, { customer: EvidenceFinding[]; competitor: EvidenceFinding[] }>();

  for (const finding of findings) {
    try {
      assertEvidencePolicy(finding);
    } catch (error) {
      rejectedFindings.push({
        findingId: finding?.id ?? "",
        reason: error instanceof Error ? error.message : "Failed evidence policy",
      });
      continue;
    }

    if (finding.scope !== "customer" && finding.scope !== "competitor") {
      rejectedFindings.push({
        findingId: finding.id,
        reason: `Scope "${finding.scope}" is excluded from direct customer-vs-competitor comparison`,
      });
      continue;
    }

    if (finding.provenance !== undefined) {
      const check = validateEvidenceProvenance(finding);
      if (check.status === "INVALID") {
        rejectedFindings.push({
          findingId: finding.id,
          reason: `Invalid provenance: ${check.reason}`,
        });
        continue;
      }
    }

    const c = finding.comparison;
    if (
      !c ||
      !c.intent?.trim() ||
      !c.market?.trim() ||
      !c.measurement?.trim() ||
      !isValidDateOnly(c.dateRange?.start) ||
      !isValidDateOnly(c.dateRange?.end) ||
      c.dateRange.start > c.dateRange.end
    ) {
      rejectedFindings.push({
        findingId: finding.id,
        reason: "Missing or invalid comparison dimensions (intent, market, device, dateRange, measurement)",
      });
      continue;
    }

    const key = JSON.stringify([
      norm(finding.category),
      norm(c.intent),
      norm(c.market),
      c.device,
      c.dateRange.start,
      c.dateRange.end,
      norm(c.measurement),
    ]);
    const bucket = buckets.get(key) ?? { customer: [], competitor: [] };
    if (finding.scope === "customer") bucket.customer.push(finding);
    else bucket.competitor.push(finding);
    buckets.set(key, bucket);
  }

  const compatibleComparisons: CompatibleComparisonPair[] = [];
  for (const [comparisonKey, bucket] of [...buckets.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    if (bucket.customer.length === 0 || bucket.competitor.length === 0) {
      for (const unpaired of [...bucket.customer, ...bucket.competitor]) {
        rejectedFindings.push({
          findingId: unpaired.id,
          reason: "No compatible counterpart evidence on the opposite scope (customer vs competitor) with matching dimensions",
        });
      }
      continue;
    }

    const customerSources = new Set(bucket.customer.map(getCanonicalSourceIdentity));
    const competitorSources = new Set(bucket.competitor.map(getCanonicalSourceIdentity));
    const combined = [...bucket.customer, ...bucket.competitor];
    const consistency = evaluateCrossSourceConsistency(combined);
    const calibrated = calibrateEvidenceConfidence(combined, {
      referenceTime: parsedRefTime.iso,
      hasCrossSourceConflict: consistency.overallStatus === "CONFLICTS_DETECTED",
    });

    const sample = bucket.customer[0];
    const c = sample.comparison!;
    compatibleComparisons.push({
      comparisonKey,
      category: sample.category,
      intent: c.intent,
      market: c.market,
      device: c.device,
      dateRange: { ...c.dateRange },
      measurement: c.measurement,
      customerEvidenceIds: bucket.customer.map(f => f.id).sort((a, b) => a.localeCompare(b)),
      competitorEvidenceIds: bucket.competitor.map(f => f.id).sort((a, b) => a.localeCompare(b)),
      calibratedConfidence: calibrated.calibratedConfidence,
      customerIndependentSources: customerSources.size,
      competitorIndependentSources: competitorSources.size,
      summary: `Compatible comparison for ${sample.category} (${c.intent}, ${c.market}, ${c.device}, ${c.dateRange.start}..${c.dateRange.end}, ${c.measurement}) backed by ${customerSources.size} customer source(s) and ${competitorSources.size} competitor source(s).`,
      limitations: [...new Set([BOUNDARY_NOTICE, ...calibrated.limitations])],
    });
  }

  rejectedFindings.sort((a, b) => a.findingId.localeCompare(b.findingId) || a.reason.localeCompare(b.reason));

  return {
    referenceTime: parsedRefTime.iso,
    compatibleComparisons,
    rejectedFindings,
    boundaryNotice: BOUNDARY_NOTICE,
    limitations: [...new Set([BOUNDARY_NOTICE, ...compatibleComparisons.flatMap(c => c.limitations)])],
  };
}
