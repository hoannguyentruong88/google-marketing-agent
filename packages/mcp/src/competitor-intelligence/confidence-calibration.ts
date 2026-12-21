import type { Confidence, EvidenceClass, EvidenceFinding } from "./types.js";
import { validateEvidenceProvenance } from "./provenance-integrity.js";
import { assessEvidenceFreshness, type FreshnessPolicyMap, type FreshnessStatus } from "./evidence-freshness.js";
import { getCanonicalSourceIdentity } from "./cross-source-consistency.js";

export interface ConfidenceCalibrationOptions {
  referenceTime: string;
  freshnessPolicies?: Partial<FreshnessPolicyMap>;
  /** True when cross-source conflict was detected for this claim/group. */
  hasCrossSourceConflict?: boolean;
}

export interface ConfidenceFactorDetail {
  factor: "evidence_class" | "provenance" | "freshness" | "coverage" | "source_independence" | "cross_source_conflict";
  ceiling: Confidence;
  reason: string;
}

export interface CalibratedConfidenceResult {
  calibratedConfidence: Confidence;
  /** Numeric transparency index in [0, 1] aligned to the calibrated tier; never inflated by duplicates. */
  score: number;
  independentSourceCount: number;
  duplicateRecordCount: number;
  totalRecordCount: number;
  evidenceIds: string[];
  factors: ConfidenceFactorDetail[];
  limitations: string[];
}

const CONFIDENCE_RANK: Record<Confidence, number> = { low: 0, medium: 1, high: 2 };
const RANK_TO_CONFIDENCE: readonly Confidence[] = ["low", "medium", "high"];
const CLASS_CEILING: Record<EvidenceClass, Confidence> = {
  VERIFIED: "high",
  PUBLIC_OBSERVATION: "medium",
  THIRD_PARTY_ESTIMATE: "low",
  INFERENCE: "low",
  UNKNOWN: "low",
};

function minConfidence(a: Confidence, b: Confidence): Confidence {
  return CONFIDENCE_RANK[a] <= CONFIDENCE_RANK[b] ? a : b;
}

function worstFreshness(statuses: FreshnessStatus[]): FreshnessStatus {
  if (statuses.includes("stale")) return "stale";
  if (statuses.includes("unknown")) return "unknown";
  if (statuses.includes("aging")) return "aging";
  return "fresh";
}

/**
 * Transparently calibrates confidence across one or more supporting findings.
 * Accounts for evidence class, provenance integrity, observation freshness, source coverage,
 * cross-source conflicts, and strict source independence (never double-counting duplicate sources).
 */
export function calibrateEvidenceConfidence(
  findings: EvidenceFinding[],
  options: ConfidenceCalibrationOptions,
): CalibratedConfidenceResult {
  if (!Array.isArray(findings)) {
    throw new Error("Findings must be an array");
  }
  if (!options || typeof options.referenceTime !== "string") {
    throw new Error("Calibration options require a strict ISO 8601 referenceTime");
  }
  if (findings.length === 0) {
    return {
      calibratedConfidence: "low",
      score: 0,
      independentSourceCount: 0,
      duplicateRecordCount: 0,
      totalRecordCount: 0,
      evidenceIds: [],
      factors: [{ factor: "source_independence", ceiling: "low", reason: "No supporting evidence supplied." }],
      limitations: ["No supporting evidence supplied; confidence defaults to low."],
    };
  }

  const bySource = new Map<string, EvidenceFinding>();
  for (const f of findings) {
    const sid = getCanonicalSourceIdentity(f);
    const existing = bySource.get(sid);
    if (
      !existing ||
      CONFIDENCE_RANK[f.confidence] < CONFIDENCE_RANK[existing.confidence] ||
      (f.confidence === existing.confidence && f.id.localeCompare(existing.id) < 0)
    ) {
      bySource.set(sid, f);
    }
  }

  const uniqueFindings = [...bySource.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([, f]) => f);
  const independentSourceCount = uniqueFindings.length;
  const duplicateRecordCount = findings.length - independentSourceCount;

  const factors: ConfidenceFactorDetail[] = [];
  const limitations: string[] = [];

  if (duplicateRecordCount > 0) {
    limitations.push(`Suppressed ${duplicateRecordCount} duplicate record(s) from repeated sources; duplicate copies never increase confidence.`);
  }

  let classCeiling: Confidence = "high";
  for (const f of uniqueFindings) {
    const perFindingCap = minConfidence(CLASS_CEILING[f.evidenceClass], f.confidence);
    classCeiling = minConfidence(classCeiling, perFindingCap);
  }
  factors.push({
    factor: "evidence_class",
    ceiling: classCeiling,
    reason: `Conservative ceiling from evidence classes (${[...new Set(uniqueFindings.map(f => f.evidenceClass))].sort().join(", ")}) and declared confidence.`,
  });

  let provenanceCeiling: Confidence = "high";
  let missingOrInvalidProvenance = 0;
  for (const f of uniqueFindings) {
    if (!f.provenance) {
      missingOrInvalidProvenance++;
      provenanceCeiling = "low";
      limitations.push(`Finding ${f.id} lacks provenance metadata; confidence capped at low.`);
    } else {
      const validation = validateEvidenceProvenance(f);
      if (validation.status === "INVALID") {
        missingOrInvalidProvenance++;
        provenanceCeiling = "low";
        limitations.push(`Finding ${f.id} failed provenance validation (${validation.reason}); confidence capped at low.`);
      }
    }
  }
  factors.push({
    factor: "provenance",
    ceiling: provenanceCeiling,
    reason: missingOrInvalidProvenance === 0
      ? "All independent sources passed strict provenance validation."
      : `${missingOrInvalidProvenance} independent source(s) have missing or invalid provenance.`,
  });

  const freshnessAssessments = uniqueFindings.map(f =>
    assessEvidenceFreshness(f, options.referenceTime, options.freshnessPolicies),
  );
  const worstFresh = worstFreshness(freshnessAssessments.map(a => a.status));
  const freshnessCeiling: Confidence =
    worstFresh === "fresh" ? "high" : worstFresh === "aging" ? "medium" : "low";
  if (worstFresh !== "fresh") {
    limitations.push(`Worst evidence freshness is ${worstFresh}; confidence capped at ${freshnessCeiling}.`);
  }
  factors.push({
    factor: "freshness",
    ceiling: freshnessCeiling,
    reason: `Worst freshness across ${independentSourceCount} independent source(s) is ${worstFresh}.`,
  });

  const coverageStatuses = uniqueFindings.map(f => f.provenance?.coverageStatus ?? "unknown");
  const coverageCeiling: Confidence = coverageStatuses.includes("unknown")
    ? "low"
    : coverageStatuses.includes("partial")
      ? "medium"
      : "high";
  if (coverageCeiling !== "high") {
    limitations.push(`Source coverage includes partial or unknown records; confidence capped at ${coverageCeiling}.`);
  }
  factors.push({
    factor: "coverage",
    ceiling: coverageCeiling,
    reason: coverageCeiling === "high"
      ? "All independent sources report complete coverage."
      : `Coverage is not complete across all independent sources (${[...new Set(coverageStatuses)].sort().join(", ")}).`,
  });

  const allVerified = uniqueFindings.every(f => f.evidenceClass === "VERIFIED");
  const independenceCeiling: Confidence =
    independentSourceCount >= 2 || allVerified ? "high" : "medium";
  factors.push({
    factor: "source_independence",
    ceiling: independenceCeiling,
    reason: independentSourceCount >= 2
      ? `Corroborated by ${independentSourceCount} independent source(s) (${duplicateRecordCount} duplicate(s) ignored).`
      : allVerified
        ? "Single verified customer account source (no duplicate inflation)."
        : "Single non-verified independent source; requires independent corroboration for higher confidence.",
  });

  const conflictCeiling: Confidence = options.hasCrossSourceConflict ? "low" : "high";
  if (options.hasCrossSourceConflict) {
    limitations.push("Cross-source conflict detected; confidence capped at low until resolved.");
  }
  factors.push({
    factor: "cross_source_conflict",
    ceiling: conflictCeiling,
    reason: options.hasCrossSourceConflict
      ? "Conflicting observations detected across independent sources."
      : "No cross-source conflicts flagged.",
  });

  const finalRank = Math.min(...factors.map(f => CONFIDENCE_RANK[f.ceiling]));
  const calibratedConfidence = RANK_TO_CONFIDENCE[finalRank];

  const scoreByTier: Record<Confidence, number> = {
    high: independentSourceCount >= 2 ? 0.9 : 0.85,
    medium: independentSourceCount >= 2 ? 0.65 : 0.6,
    low: missingOrInvalidProvenance > 0 || options.hasCrossSourceConflict ? 0.2 : 0.35,
  };

  return {
    calibratedConfidence,
    score: scoreByTier[calibratedConfidence],
    independentSourceCount,
    duplicateRecordCount,
    totalRecordCount: findings.length,
    evidenceIds: uniqueFindings.map(f => f.id).sort((a, b) => a.localeCompare(b)),
    factors,
    limitations: [...new Set([...limitations, ...uniqueFindings.flatMap(f => f.limitations)])],
  };
}
