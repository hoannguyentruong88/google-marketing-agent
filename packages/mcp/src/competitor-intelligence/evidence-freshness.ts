import type { EvidenceFinding, EvidenceProvenance, SourcePlane } from "./types.js";
import { parseStrictIsoTimestamp } from "./provenance-integrity.js";

export type FreshnessStatus = "fresh" | "aging" | "stale" | "unknown";

export interface SourceFreshnessPolicy {
  /** Maximum age in hours (inclusive) for evidence to be considered fresh. */
  freshWithinHours: number;
  /** Maximum age in hours (inclusive) for evidence to be considered aging before becoming stale. */
  agingWithinHours: number;
}

export type FreshnessPolicyMap = Record<EvidenceProvenance["sourceType"], SourceFreshnessPolicy>;

export const DEFAULT_FRESHNESS_POLICIES: Readonly<FreshnessPolicyMap> = Object.freeze({
  google_ads: Object.freeze({ freshWithinHours: 24, agingWithinHours: 72 }),
  ga4: Object.freeze({ freshWithinHours: 24, agingWithinHours: 72 }),
  gsc: Object.freeze({ freshWithinHours: 72, agingWithinHours: 168 }),
  gtm: Object.freeze({ freshWithinHours: 48, agingWithinHours: 168 }),
  public_page: Object.freeze({ freshWithinHours: 24, agingWithinHours: 168 }),
  third_party: Object.freeze({ freshWithinHours: 168, agingWithinHours: 720 }),
  user_supplied: Object.freeze({ freshWithinHours: 72, agingWithinHours: 336 }),
});

export interface EvidenceFreshnessAssessment {
  findingId: string;
  sourceType: EvidenceProvenance["sourceType"];
  sourceTypeInferred: boolean;
  status: FreshnessStatus;
  observedAt: string | null;
  collectedAt: string | null;
  referenceTime: string;
  /** Age of observation in hours at referenceTime; null when unknown/invalid/future. */
  ageHours: number | null;
  /** Difference (collectedAt - observedAt) in hours when both are valid; null otherwise. */
  collectionLagHours: number | null;
  policyApplied: SourceFreshnessPolicy;
  rationale: string;
  limitations: string[];
}

export interface EvidenceFreshnessSummary {
  referenceTime: string;
  overallStatus: FreshnessStatus;
  counts: {
    total: number;
    fresh: number;
    aging: number;
    stale: number;
    unknown: number;
  };
  assessments: EvidenceFreshnessAssessment[];
  limitations: string[];
}

const MS_PER_HOUR = 3_600_000;

function round4(value: number): number {
  return Math.round(value * 10_000) / 10_000;
}

function validatePolicy(sourceType: string, policy: SourceFreshnessPolicy): SourceFreshnessPolicy {
  if (!policy || typeof policy !== "object") {
    throw new Error(`Freshness policy for ${sourceType} must be an object`);
  }
  if (typeof policy.freshWithinHours !== "number" || !Number.isFinite(policy.freshWithinHours) || policy.freshWithinHours <= 0) {
    throw new Error(`freshWithinHours for ${sourceType} must be a finite positive number`);
  }
  if (typeof policy.agingWithinHours !== "number" || !Number.isFinite(policy.agingWithinHours) || policy.agingWithinHours < policy.freshWithinHours) {
    throw new Error(`agingWithinHours for ${sourceType} must be >= freshWithinHours`);
  }
  return { freshWithinHours: policy.freshWithinHours, agingWithinHours: policy.agingWithinHours };
}

export function resolveFreshnessPolicies(
  overrides: Partial<FreshnessPolicyMap> = {},
): FreshnessPolicyMap {
  const merged: FreshnessPolicyMap = { ...DEFAULT_FRESHNESS_POLICIES };
  for (const key of Object.keys(DEFAULT_FRESHNESS_POLICIES) as Array<EvidenceProvenance["sourceType"]>) {
    if (overrides[key] !== undefined) {
      merged[key] = validatePolicy(key, overrides[key]!);
    }
  }
  return merged;
}

function inferSourceTypeFromPlane(sourcePlane: SourcePlane): EvidenceProvenance["sourceType"] {
  switch (sourcePlane) {
    case "PUBLIC_COMPETITOR": return "public_page";
    case "THIRD_PARTY_PROVIDER": return "third_party";
    case "USER_SUPPLIED": return "user_supplied";
    case "CUSTOMER_GOOGLE_ACCOUNT": return "google_ads";
  }
}

/**
 * Evaluates evidence freshness strictly against observation time (`observedAt`), never substituting
 * collection time (`provenance.collectedAt`) as the observation timestamp.
 */
export function assessEvidenceFreshness(
  finding: EvidenceFinding,
  referenceTime: string,
  policyOverrides: Partial<FreshnessPolicyMap> = {},
): EvidenceFreshnessAssessment {
  const parsedReference = parseStrictIsoTimestamp(referenceTime);
  if (!parsedReference.ok) {
    throw new Error(`Invalid freshness referenceTime: ${parsedReference.reason}`);
  }
  const policies = resolveFreshnessPolicies(policyOverrides);

  const findingId = typeof finding?.id === "string" ? finding.id : "";
  const hasExplicitSourceType =
    finding?.provenance !== undefined &&
    Object.prototype.hasOwnProperty.call(DEFAULT_FRESHNESS_POLICIES, finding.provenance.sourceType);
  const sourceType: EvidenceProvenance["sourceType"] = hasExplicitSourceType
    ? finding.provenance!.sourceType
    : inferSourceTypeFromPlane(finding.sourcePlane);
  const policyApplied = policies[sourceType];

  const limitations: string[] = [];
  if (!hasExplicitSourceType) {
    limitations.push(`Source type was inferred as ${sourceType} because provenance.sourceType was absent`);
  }

  const parsedObserved = parseStrictIsoTimestamp(finding?.observedAt);
  const parsedCollected = finding?.provenance?.collectedAt !== undefined
    ? parseStrictIsoTimestamp(finding.provenance.collectedAt)
    : null;

  const collectedAtIso = parsedCollected?.ok ? parsedCollected.iso : null;
  if (parsedCollected && !parsedCollected.ok) {
    limitations.push("Provenance collectedAt timestamp is invalid and excluded from collection lag analysis");
  }

  if (!parsedObserved.ok) {
    limitations.push(`Observation timestamp is invalid or missing (${parsedObserved.reason}); freshness cannot be inferred from collectedAt`);
    return {
      findingId,
      sourceType,
      sourceTypeInferred: !hasExplicitSourceType,
      status: "unknown",
      observedAt: null,
      collectedAt: collectedAtIso,
      referenceTime: parsedReference.iso,
      ageHours: null,
      collectionLagHours: null,
      policyApplied,
      rationale: "Freshness is unknown because observedAt is missing or invalid; collection time is never used as observation time.",
      limitations,
    };
  }

  const collectionLagHours = parsedCollected?.ok
    ? round4((parsedCollected.epochMs - parsedObserved.epochMs) / MS_PER_HOUR)
    : null;
  if (collectionLagHours !== null && collectionLagHours < 0) {
    limitations.push("collectedAt precedes observedAt; provenance timeline is inconsistent");
  } else if (collectionLagHours !== null && collectionLagHours > policyApplied.freshWithinHours) {
    limitations.push(`Collection lag of ${collectionLagHours}h exceeds fresh window; freshness reflects observedAt, not recent collection time`);
  }

  const ageMs = parsedReference.epochMs - parsedObserved.epochMs;
  if (ageMs < 0) {
    limitations.push("observedAt is in the future relative to referenceTime; freshness marked unknown");
    return {
      findingId,
      sourceType,
      sourceTypeInferred: !hasExplicitSourceType,
      status: "unknown",
      observedAt: parsedObserved.iso,
      collectedAt: collectedAtIso,
      referenceTime: parsedReference.iso,
      ageHours: null,
      collectionLagHours,
      policyApplied,
      rationale: "Observation timestamp is later than referenceTime; cannot classify as fresh.",
      limitations,
    };
  }

  const ageHours = round4(ageMs / MS_PER_HOUR);
  const freshLimitMs = policyApplied.freshWithinHours * MS_PER_HOUR;
  const agingLimitMs = policyApplied.agingWithinHours * MS_PER_HOUR;

  let status: FreshnessStatus;
  let rationale: string;
  if (ageMs <= freshLimitMs) {
    status = "fresh";
    rationale = `Observed ${ageHours}h before reference time (within ${policyApplied.freshWithinHours}h fresh window for ${sourceType}).`;
  } else if (ageMs <= agingLimitMs) {
    status = "aging";
    rationale = `Observed ${ageHours}h before reference time (within ${policyApplied.freshWithinHours}h–${policyApplied.agingWithinHours}h aging window for ${sourceType}).`;
    limitations.push(`Evidence is aging (${ageHours}h old for ${sourceType})`);
  } else {
    status = "stale";
    rationale = `Observed ${ageHours}h before reference time (exceeds ${policyApplied.agingWithinHours}h aging window for ${sourceType}).`;
    limitations.push(`Evidence is stale (${ageHours}h old exceeds ${policyApplied.agingWithinHours}h threshold for ${sourceType})`);
  }

  return {
    findingId,
    sourceType,
    sourceTypeInferred: !hasExplicitSourceType,
    status,
    observedAt: parsedObserved.iso,
    collectedAt: collectedAtIso,
    referenceTime: parsedReference.iso,
    ageHours,
    collectionLagHours,
    policyApplied,
    rationale,
    limitations,
  };
}

/**
 * Summarizes freshness across an evidence set using conservative worst-case status aggregation.
 */
export function summarizeEvidenceFreshness(
  findings: EvidenceFinding[],
  referenceTime: string,
  policyOverrides: Partial<FreshnessPolicyMap> = {},
): EvidenceFreshnessSummary {
  const parsedReference = parseStrictIsoTimestamp(referenceTime);
  if (!parsedReference.ok) {
    throw new Error(`Invalid freshness referenceTime: ${parsedReference.reason}`);
  }
  if (!Array.isArray(findings)) {
    throw new Error("Findings must be an array");
  }
  const assessments = findings
    .map((f) => assessEvidenceFreshness(f, parsedReference.iso, policyOverrides))
    .sort((a, b) => a.findingId.localeCompare(b.findingId));

  const counts = {
    total: assessments.length,
    fresh: assessments.filter(a => a.status === "fresh").length,
    aging: assessments.filter(a => a.status === "aging").length,
    stale: assessments.filter(a => a.status === "stale").length,
    unknown: assessments.filter(a => a.status === "unknown").length,
  };

  let overallStatus: FreshnessStatus;
  if (counts.total === 0 || counts.unknown > 0) {
    overallStatus = counts.stale > 0 ? "stale" : "unknown";
  } else if (counts.stale > 0) {
    overallStatus = "stale";
  } else if (counts.aging > 0) {
    overallStatus = "aging";
  } else {
    overallStatus = "fresh";
  }

  const limitations = [...new Set([
    ...(counts.total === 0 ? ["No findings supplied for freshness evaluation"] : []),
    ...assessments.flatMap(a => a.limitations),
  ])];

  return {
    referenceTime: parsedReference.iso,
    overallStatus,
    counts,
    assessments,
    limitations,
  };
}
