import { createHash } from "node:crypto";
import type { EvidenceFinding } from "./types.js";
import { canonicalizeJson, computeEvidenceRecordSha256 } from "./integrity.js";
import type { ExplainableRecommendation } from "./recommendations.js";

export interface ResolvedEvidenceLink {
  findingId: string;
  sourcePlane: EvidenceFinding["sourcePlane"];
  evidenceClass: EvidenceFinding["evidenceClass"];
  sourceName: string;
  observedAt: string;
  recordSha256: string;
}

export interface EvidenceLinkedRecommendationItem {
  recommendation: ExplainableRecommendation;
  resolvedEvidence: ResolvedEvidenceLink[];
  unresolvedEvidenceIds: string[];
}

export interface EvidenceLinkedRecommendationPackage {
  schemaVersion: "competitor-recommendation-package-v1.57";
  packageSha256: string;
  verifiedCustomerActions: EvidenceLinkedRecommendationItem[];
  competitiveHypotheses: EvidenceLinkedRecommendationItem[];
  unresolvedEvidenceLinkCount: number;
  unbackedVerifiedActionCount: number;
  limitations: string[];
}

/**
 * Packages recommendations into an auditable evidence-linked bundle separating verified customer
 * configuration actions from competitive hypothesis experiments.
 */
export function buildRecommendationPackage(
  recommendations: ExplainableRecommendation[],
  findings: EvidenceFinding[],
  options: { failOnUnresolvedEvidence?: boolean } = {},
): EvidenceLinkedRecommendationPackage {
  if (!Array.isArray(recommendations)) throw new Error("Recommendations must be an array");
  if (!Array.isArray(findings)) throw new Error("Findings must be an array");

  const findingMap = new Map(findings.map(f => [f.id, f]));
  let unresolvedEvidenceLinkCount = 0;
  let unbackedVerifiedActionCount = 0;

  const items: EvidenceLinkedRecommendationItem[] = recommendations.map((recommendation) => {
    const resolvedEvidence: ResolvedEvidenceLink[] = [];
    const unresolvedEvidenceIds: string[] = [];

    for (const id of [...new Set(recommendation.evidenceIds)].sort((a, b) => a.localeCompare(b))) {
      const found = findingMap.get(id);
      if (!found) {
        unresolvedEvidenceIds.push(id);
        unresolvedEvidenceLinkCount++;
      } else {
        resolvedEvidence.push({
          findingId: found.id,
          sourcePlane: found.sourcePlane,
          evidenceClass: found.evidenceClass,
          sourceName: found.sourceName,
          observedAt: found.observedAt,
          recordSha256: computeEvidenceRecordSha256(found),
        });
      }
    }

    if (options.failOnUnresolvedEvidence && unresolvedEvidenceIds.length > 0) {
      throw new Error(
        `Recommendation ${recommendation.id} references unresolved evidence ID(s): ${unresolvedEvidenceIds.join(", ")}`,
      );
    }

    if (recommendation.classification === "VERIFIED_ACTION") {
      const hasVerifiedLink = resolvedEvidence.some(
        ev => ev.evidenceClass === "VERIFIED" && ev.sourcePlane === "CUSTOMER_GOOGLE_ACCOUNT",
      );
      if (!hasVerifiedLink) {
        unbackedVerifiedActionCount++;
        if (options.failOnUnresolvedEvidence) {
          throw new Error(
            `VERIFIED_ACTION recommendation ${recommendation.id} must link to at least one resolved VERIFIED customer finding`,
          );
        }
      }
    }

    return {
      recommendation,
      resolvedEvidence,
      unresolvedEvidenceIds,
    };
  });

  const verifiedCustomerActions = items.filter(i => i.recommendation.classification === "VERIFIED_ACTION");
  const competitiveHypotheses = items.filter(i => i.recommendation.classification === "HYPOTHESIS_EXPERIMENT");

  const limitations = [...new Set([
    ...(unresolvedEvidenceLinkCount > 0 ? [`${unresolvedEvidenceLinkCount} evidence link(s) could not be resolved to supplied findings`] : []),
    ...(unbackedVerifiedActionCount > 0 ? [`${unbackedVerifiedActionCount} VERIFIED_ACTION item(s) lack a resolved VERIFIED customer evidence link`] : []),
    "Verified actions apply to authorized customer Google accounts only; competitive hypotheses require controlled testing before attributing business impact.",
    ...recommendations.flatMap(r => r.limitations),
  ])];

  const unsigned = {
    schemaVersion: "competitor-recommendation-package-v1.57" as const,
    verifiedCustomerActions,
    competitiveHypotheses,
    unresolvedEvidenceLinkCount,
    unbackedVerifiedActionCount,
    limitations,
  };

  return {
    ...unsigned,
    packageSha256: createHash("sha256").update(canonicalizeJson(unsigned), "utf8").digest("hex"),
  };
}
