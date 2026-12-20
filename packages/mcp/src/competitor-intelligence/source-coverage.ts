import type { EvidenceFinding, EvidenceProvenance, SourcePlane } from "./types.js";
import { getCanonicalSourceIdentity } from "./cross-source-consistency.js";

export type CoverageStatus = "complete" | "partial" | "unknown";

export interface SourceCoverageInput {
  sourceId: string;
  sourceType: EvidenceProvenance["sourceType"];
  sourcePlane: SourcePlane;
  /** Total expected observation units (e.g. planned pages, days, or API slices). Must be > 0 when supplied. */
  expectedUnits?: number | null;
  /** Explicitly observed units (0..expectedUnits). Null/undefined indicates missing data, NOT zero. */
  observedUnits?: number | null;
  /** Explicit status when unit counts are unavailable. */
  coverageStatus?: CoverageStatus;
  unavailableReason?: string;
  limitations?: string[];
}

export interface SourceCoverageEntry {
  sourceId: string;
  sourceType: EvidenceProvenance["sourceType"];
  sourcePlane: SourcePlane;
  status: CoverageStatus;
  /** Ratio in [0, 1] only when explicitly quantifiable; null when coverage is unknown or missing. */
  score: number | null;
  observedUnits: number | null;
  expectedUnits: number | null;
  rationale: string;
  limitations: string[];
}

export interface SourceCoverageReport {
  overallStatus: CoverageStatus;
  /**
   * Overall coverage score in [0, 1] ONLY when every source is quantifiable (zero unknown sources).
   * Remains null whenever any source has unknown/missing coverage so missing data is never treated as zero.
   */
  overallScore: number | null;
  /** Mean score across sources whose coverage could be quantified, or null if none are quantifiable. */
  knownSourcesMeanScore: number | null;
  /** Fraction of sources with quantifiable coverage (0 when no sources). */
  quantifiedSourceRatio: number;
  counts: {
    total: number;
    complete: number;
    partial: number;
    unknown: number;
  };
  entries: SourceCoverageEntry[];
  rationale: string[];
  limitations: string[];
}

const VALID_SOURCE_TYPES = new Set<EvidenceProvenance["sourceType"]>([
  "google_ads",
  "ga4",
  "gsc",
  "gtm",
  "public_page",
  "third_party",
  "user_supplied",
]);

const VALID_SOURCE_PLANES = new Set<SourcePlane>([
  "PUBLIC_COMPETITOR",
  "CUSTOMER_GOOGLE_ACCOUNT",
  "THIRD_PARTY_PROVIDER",
  "USER_SUPPLIED",
]);

const VALID_STATUSES = new Set<CoverageStatus>(["complete", "partial", "unknown"]);

function round4(value: number): number {
  return Math.round(value * 10_000) / 10_000;
}

function validateNonNegativeInt(value: number, label: string): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`${label} must be a non-negative safe integer`);
  }
}

function validatePositiveInt(value: number, label: string): void {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`${label} must be a positive safe integer`);
  }
}

function evaluateSingleSource(input: SourceCoverageInput): SourceCoverageEntry {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("Source coverage input must be an object");
  }
  if (typeof input.sourceId !== "string" || !input.sourceId.trim()) {
    throw new Error("Source coverage sourceId must be a non-empty string");
  }
  const sourceId = input.sourceId.trim();
  if (!VALID_SOURCE_TYPES.has(input.sourceType)) {
    throw new Error(`Unsupported sourceType for source ${sourceId}`);
  }
  if (!VALID_SOURCE_PLANES.has(input.sourcePlane)) {
    throw new Error(`Unsupported sourcePlane for source ${sourceId}`);
  }
  if (input.coverageStatus !== undefined && !VALID_STATUSES.has(input.coverageStatus)) {
    throw new Error(`Unsupported coverageStatus for source ${sourceId}`);
  }

  const hasExpected = input.expectedUnits !== undefined && input.expectedUnits !== null;
  const hasObserved = input.observedUnits !== undefined && input.observedUnits !== null;
  if (hasExpected) validatePositiveInt(input.expectedUnits!, `expectedUnits for ${sourceId}`);
  if (hasObserved) validateNonNegativeInt(input.observedUnits!, `observedUnits for ${sourceId}`);
  if (hasExpected && hasObserved && input.observedUnits! > input.expectedUnits!) {
    throw new Error(`observedUnits cannot exceed expectedUnits for source ${sourceId}`);
  }

  const limitations = Array.isArray(input.limitations)
    ? input.limitations.filter((item): item is string => typeof item === "string" && item.trim().length > 0).map(item => item.trim())
    : [];
  if (typeof input.unavailableReason === "string" && input.unavailableReason.trim().length > 0) {
    limitations.push(`Unavailable: ${input.unavailableReason.trim()}`);
  }

  if (hasExpected && hasObserved) {
    const expected = input.expectedUnits!;
    const observed = input.observedUnits!;
    const score = round4(observed / expected);
    if (observed === expected) {
      if (input.coverageStatus === "partial" || input.coverageStatus === "unknown") {
        const status = input.coverageStatus;
        limitations.push("Declared coverage status is more conservative than unit count ratio");
        return {
          sourceId,
          sourceType: input.sourceType,
          sourcePlane: input.sourcePlane,
          status,
          score: status === "unknown" ? null : score,
          observedUnits: observed,
          expectedUnits: expected,
          rationale: `Observed ${observed}/${expected} units, downgraded to ${status} by explicit coverage status`,
          limitations: [...new Set(limitations)],
        };
      }
      return {
        sourceId,
        sourceType: input.sourceType,
        sourcePlane: input.sourcePlane,
        status: "complete",
        score: 1,
        observedUnits: observed,
        expectedUnits: expected,
        rationale: `Observed all ${observed}/${expected} expected units`,
        limitations: [...new Set(limitations)],
      };
    }

    if (observed === 0) {
      limitations.push("Zero expected units were observed; absence of observations is not proof of competitor inactivity");
    } else {
      limitations.push(`Partial unit coverage: ${observed} of ${expected} expected units observed`);
    }
    return {
      sourceId,
      sourceType: input.sourceType,
      sourcePlane: input.sourcePlane,
      status: "partial",
      score,
      observedUnits: observed,
      expectedUnits: expected,
      rationale: `Observed ${observed}/${expected} expected units (${round4(score * 100)}%)`,
      limitations: [...new Set(limitations)],
    };
  }

  if (hasExpected !== hasObserved) {
    limitations.push("Coverage denominator or numerator is missing; missing data is marked unknown rather than zero");
    return {
      sourceId,
      sourceType: input.sourceType,
      sourcePlane: input.sourcePlane,
      status: "unknown",
      score: null,
      observedUnits: hasObserved ? input.observedUnits! : null,
      expectedUnits: hasExpected ? input.expectedUnits! : null,
      rationale: "Cannot compute numeric coverage ratio because either expectedUnits or observedUnits is missing",
      limitations: [...new Set(limitations)],
    };
  }

  const status: CoverageStatus = input.coverageStatus ?? "unknown";
  if (status === "complete") {
    limitations.push("Declared complete without unit counts; completeness is caller-asserted and numeric coverage score is withheld");
    return {
      sourceId,
      sourceType: input.sourceType,
      sourcePlane: input.sourcePlane,
      status: "complete",
      score: null,
      observedUnits: null,
      expectedUnits: null,
      rationale: "Caller-declared complete coverage without explicit unit counts; numeric score withheld",
      limitations: [...new Set(limitations)],
    };
  }
  if (status === "partial") {
    limitations.push("Declared partial without unit counts; exact coverage ratio is unknown");
    return {
      sourceId,
      sourceType: input.sourceType,
      sourcePlane: input.sourcePlane,
      status: "partial",
      score: null,
      observedUnits: null,
      expectedUnits: null,
      rationale: "Declared partial coverage without explicit unit counts; numeric score withheld",
      limitations: [...new Set(limitations)],
    };
  }
  limitations.push("Source coverage is unknown; missing data is not interpreted as zero");
  return {
    sourceId,
    sourceType: input.sourceType,
    sourcePlane: input.sourcePlane,
    status: "unknown",
    score: null,
    observedUnits: null,
    expectedUnits: null,
    rationale: "Coverage status is unknown and no unit counts were supplied",
    limitations: [...new Set(limitations)],
  };
}

/**
 * Quantifies source coverage using explicit, explainable inputs.
 * Distinguishes complete, partial, and unknown coverage without ever interpreting missing data as zero.
 */
export function scoreSourceCoverage(inputs: SourceCoverageInput[]): SourceCoverageReport {
  if (!Array.isArray(inputs)) {
    throw new Error("Source coverage inputs must be an array");
  }
  const seen = new Set<string>();
  const entries = inputs.map((item) => {
    const entry = evaluateSingleSource(item);
    if (seen.has(entry.sourceId)) {
      throw new Error(`Duplicate sourceId in coverage inputs: ${entry.sourceId}`);
    }
    seen.add(entry.sourceId);
    return entry;
  }).sort((a, b) => a.sourceId.localeCompare(b.sourceId));

  const total = entries.length;
  const complete = entries.filter(e => e.status === "complete").length;
  const partial = entries.filter(e => e.status === "partial").length;
  const unknown = entries.filter(e => e.status === "unknown").length;

  const quantified = entries.filter((e): e is SourceCoverageEntry & { score: number } => e.score !== null);
  const knownSourcesMeanScore = quantified.length > 0
    ? round4(quantified.reduce((sum, e) => sum + e.score, 0) / quantified.length)
    : null;
  const quantifiedSourceRatio = total > 0 ? round4(quantified.length / total) : 0;

  let overallStatus: CoverageStatus;
  if (total === 0 || (complete === 0 && partial === 0)) {
    overallStatus = "unknown";
  } else if (complete === total) {
    overallStatus = "complete";
  } else {
    overallStatus = "partial";
  }

  const overallScore = total > 0 && quantified.length === total && unknown === 0
    ? knownSourcesMeanScore
    : null;

  const rationale: string[] = [];
  if (total === 0) {
    rationale.push("No sources were supplied; overall coverage is unknown.");
  } else {
    rationale.push(`Evaluated ${total} source(s): ${complete} complete, ${partial} partial, ${unknown} unknown.`);
    if (overallScore !== null) {
      rationale.push(`All ${total} source(s) were quantifiable with mean coverage score ${overallScore}.`);
    } else if (knownSourcesMeanScore !== null) {
      rationale.push(`Overall numeric score withheld because ${total - quantified.length} source(s) lack quantifiable coverage; mean across ${quantified.length} quantifiable source(s) is ${knownSourcesMeanScore}.`);
    } else {
      rationale.push("No sources had quantifiable numeric coverage; overall score is null.");
    }
  }

  const limitations = [...new Set([
    ...(total === 0 ? ["No sources evaluated; missing sources do not imply zero competitor activity"] : []),
    ...(unknown > 0 ? [`${unknown} source(s) have unknown coverage; missing data is excluded rather than coerced to zero`] : []),
    ...entries.flatMap(e => e.limitations),
  ])];

  return {
    overallStatus,
    overallScore,
    knownSourcesMeanScore,
    quantifiedSourceRatio,
    counts: { total, complete, partial, unknown },
    entries,
    rationale,
    limitations,
  };
}

function inferFallbackSourceType(sourcePlane: SourcePlane): EvidenceProvenance["sourceType"] {
  switch (sourcePlane) {
    case "PUBLIC_COMPETITOR": return "public_page";
    case "THIRD_PARTY_PROVIDER": return "third_party";
    case "USER_SUPPLIED": return "user_supplied";
    case "CUSTOMER_GOOGLE_ACCOUNT": return "google_ads";
  }
}

const COVERAGE_CONSERVATIVE_RANK: Record<CoverageStatus, number> = {
  unknown: 0,
  partial: 1,
  complete: 2,
};

/**
 * Derives an explainable source coverage report directly from EvidenceFinding records,
 * aggregated by canonical source identity so duplicate records from the same source do not
 * inflate source counts. Findings without provenance are recorded as unknown rather than zero.
 */
export function scoreFindingsCoverage(findings: EvidenceFinding[]): SourceCoverageReport {
  if (!Array.isArray(findings)) {
    throw new Error("Findings must be an array");
  }
  const byCanonicalSource = new Map<string, SourceCoverageInput>();
  for (const finding of findings) {
    if (!finding || typeof finding !== "object") {
      throw new Error("Each finding must be an object");
    }
    const sourceId = getCanonicalSourceIdentity(finding);
    const provenance = finding.provenance;
    const sourceType = provenance?.sourceType ?? inferFallbackSourceType(finding.sourcePlane);
    const coverageStatus: CoverageStatus = provenance?.coverageStatus ?? "unknown";
    const limitations = [...(Array.isArray(finding.limitations) ? finding.limitations : [])];
    if (!provenance) {
      limitations.push("Finding omitted provenance metadata; coverage recorded as unknown");
    }
    const existing = byCanonicalSource.get(sourceId);
    if (!existing) {
      byCanonicalSource.set(sourceId, {
        sourceId,
        sourceType,
        sourcePlane: finding.sourcePlane,
        coverageStatus,
        limitations,
      });
    } else {
      const mergedStatus =
        COVERAGE_CONSERVATIVE_RANK[coverageStatus] < COVERAGE_CONSERVATIVE_RANK[existing.coverageStatus ?? "unknown"]
          ? coverageStatus
          : existing.coverageStatus;
      existing.coverageStatus = mergedStatus;
      existing.limitations = [...new Set([...(existing.limitations ?? []), ...limitations])];
    }
  }
  return scoreSourceCoverage([...byCanonicalSource.values()]);
}
