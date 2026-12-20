import type { Confidence, EvidenceFinding, Opportunity } from "./types.js";
import { calibrateEvidenceConfidence } from "./confidence-calibration.js";
import type { FreshnessPolicyMap } from "./evidence-freshness.js";

export type EffortTier = "low" | "medium" | "high";
export type PriorityTier = "P1" | "P2" | "P3";

export interface OpportunityStrategicContext {
  effortTier?: EffortTier;
  customerAlignmentScore?: number;
}

export interface PrioritizedOpportunity {
  opportunity: Opportunity;
  priorityTier: PriorityTier;
  priorityScore: number;
  calibratedConfidence: Confidence;
  independentSourceCount: number;
  supportingEvidenceIds: string[];
  scoringBreakdown: {
    confidenceWeight: number;
    independenceWeight: number;
    effortWeight: number;
    alignmentWeight: number;
  };
  explanation: string;
  limitations: string[];
}

export interface PrioritizeOpportunitiesOptions {
  referenceTime: string;
  freshnessPolicies?: Partial<FreshnessPolicyMap>;
  contextByTitle?: Record<string, OpportunityStrategicContext>;
}

const CONFIDENCE_POINTS: Record<Confidence, number> = { low: 0.25, medium: 0.6, high: 0.95 };
const EFFORT_POINTS: Record<EffortTier, number> = { low: 1.0, medium: 0.65, high: 0.35 };

function round4(value: number): number {
  return Math.round(value * 10_000) / 10_000;
}

/**
 * Ranks opportunities deterministically using calibrated evidence confidence, independent source count,
 * and optional customer effort/alignment inputs—never fabricated competitor ROI or ad spend.
 */
export function prioritizeOpportunitiesWithEvidence(
  opportunities: Opportunity[],
  findings: EvidenceFinding[],
  options: PrioritizeOpportunitiesOptions,
): PrioritizedOpportunity[] {
  if (!Array.isArray(opportunities)) throw new Error("Opportunities must be an array");
  if (!Array.isArray(findings)) throw new Error("Findings must be an array");

  const findingById = new Map(findings.map(f => [f.id, f]));

  const ranked = opportunities.map((opportunity): PrioritizedOpportunity => {
    const supportingFindings: EvidenceFinding[] = [];
    const missingIds: string[] = [];
    for (const id of opportunity.evidenceIds) {
      const found = findingById.get(id);
      if (found) supportingFindings.push(found);
      else missingIds.push(id);
    }

    const calibration = calibrateEvidenceConfidence(supportingFindings, {
      referenceTime: options.referenceTime,
      freshnessPolicies: options.freshnessPolicies,
    });

    const ctx = options.contextByTitle?.[opportunity.title] ?? {};
    const effortTier: EffortTier = ctx.effortTier ?? "medium";
    const alignmentScore = ctx.customerAlignmentScore ?? 0.5;
    if (typeof alignmentScore !== "number" || !Number.isFinite(alignmentScore) || alignmentScore < 0 || alignmentScore > 1) {
      throw new Error(`customerAlignmentScore for "${opportunity.title}" must be between 0 and 1`);
    }

    const confidenceWeight = round4(CONFIDENCE_POINTS[calibration.calibratedConfidence] * 0.45);
    const independenceNormalized = Math.min(calibration.independentSourceCount, 4) / 4;
    const independenceWeight = round4(independenceNormalized * 0.2);
    const effortWeight = round4(EFFORT_POINTS[effortTier] * 0.15);
    const alignmentWeight = round4(alignmentScore * 0.2);

    const priorityScore = round4(confidenceWeight + independenceWeight + effortWeight + alignmentWeight);
    const priorityTier: PriorityTier =
      priorityScore >= 0.72 && calibration.calibratedConfidence !== "low"
        ? "P1"
        : priorityScore >= 0.48
          ? "P2"
          : "P3";

    const limitations = [...new Set([
      ...calibration.limitations,
      ...(missingIds.length > 0 ? [`Missing referenced evidence ID(s): ${missingIds.join(", ")}`] : []),
      "Priority score reflects calibrated evidence quality, source independence, and customer effort/alignment—not unverified competitor revenue or ROAS.",
    ])];

    const explanation =
      `Assigned ${priorityTier} (score ${priorityScore}) based on ${calibration.calibratedConfidence} calibrated confidence ` +
      `across ${calibration.independentSourceCount} independent source(s) [${calibration.evidenceIds.join(", ")}], ` +
      `${effortTier} implementation effort, and ${alignmentScore} customer alignment.`;

    return {
      opportunity,
      priorityTier,
      priorityScore,
      calibratedConfidence: calibration.calibratedConfidence,
      independentSourceCount: calibration.independentSourceCount,
      supportingEvidenceIds: calibration.evidenceIds,
      scoringBreakdown: {
        confidenceWeight,
        independenceWeight,
        effortWeight,
        alignmentWeight,
      },
      explanation,
      limitations,
    };
  });

  return ranked.sort((a, b) =>
    b.priorityScore - a.priorityScore ||
    a.opportunity.title.localeCompare(b.opportunity.title) ||
    a.supportingEvidenceIds.join("\u0000").localeCompare(b.supportingEvidenceIds.join("\u0000")),
  );
}
