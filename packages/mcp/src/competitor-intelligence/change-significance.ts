import type { CompetitorPageChangeReport } from "./change-detection.js";
import type { MessagingChangeAnalysis } from "./messaging-analysis.js";

export type SignificanceTier = "NONE" | "LOW" | "MEDIUM" | "HIGH";

export interface ChangeSignificanceScore {
  normalizedUrl: string;
  significanceTier: SignificanceTier;
  significanceScore: number;
  drivers: {
    ctaShiftScore: number;
    headlineShiftScore: number;
    themeShiftScore: number;
    metadataShiftScore: number;
    bodyCopyShiftScore: number;
  };
  rationale: string;
  limitations: string[];
}

function round4(value: number): number {
  return Math.round(value * 10_000) / 10_000;
}

/**
 * Deterministically scores the structural/messaging significance of an observed competitor page change.
 * Guarantees UNCHANGED and NOISE_ONLY reports always receive score 0 and tier NONE.
 */
export function scoreCompetitorChangeSignificance(
  changeReport: CompetitorPageChangeReport,
  messagingAnalysis?: MessagingChangeAnalysis,
): ChangeSignificanceScore {
  if (!changeReport || typeof changeReport !== "object") {
    throw new Error("changeReport is required");
  }
  if (messagingAnalysis && messagingAnalysis.normalizedUrl !== changeReport.normalizedUrl) {
    throw new Error("messagingAnalysis URL must match changeReport URL");
  }

  if (changeReport.status !== "MEANINGFUL_CHANGE") {
    return {
      normalizedUrl: changeReport.normalizedUrl,
      significanceTier: "NONE",
      significanceScore: 0,
      drivers: {
        ctaShiftScore: 0,
        headlineShiftScore: 0,
        themeShiftScore: 0,
        metadataShiftScore: 0,
        bodyCopyShiftScore: 0,
      },
      rationale: `No meaningful change observed (${changeReport.status}); significance score is 0.`,
      limitations: [
        "Significance reflects observable HTML/messaging delta magnitude only, not competitor conversion or revenue impact.",
      ],
    };
  }

  const changedFields = new Set(changeReport.changes.map(c => c.field));
  const ctaCategoryDelta = (messagingAnalysis?.ctaCategoriesAdded.length ?? 0) + (messagingAnalysis?.ctaCategoriesRemoved.length ?? 0);
  const ctaTextChanged = changedFields.has("ctaTexts");
  const ctaShiftScore = ctaCategoryDelta > 0 ? 0.3 : ctaTextChanged ? 0.18 : 0;

  const headlineShiftScore = changedFields.has("headings") || messagingAnalysis?.headlineChanged ? 0.25 : 0;

  const themeDelta = (messagingAnalysis?.themesAdded.length ?? 0) + (messagingAnalysis?.themesRemoved.length ?? 0);
  const themeShiftScore = themeDelta >= 2 ? 0.2 : themeDelta === 1 ? 0.12 : 0;

  const metaChangedCount = ["title", "metaDescription", "ogTitle", "ogDescription", "canonicalUrl"]
    .filter(f => changedFields.has(f as never)).length;
  const metadataShiftScore = metaChangedCount >= 2 ? 0.15 : metaChangedCount === 1 ? 0.08 : 0;

  const bodyCopyShiftScore = changedFields.has("visibleText") ? 0.1 : 0;

  const significanceScore = round4(Math.min(1, ctaShiftScore + headlineShiftScore + themeShiftScore + metadataShiftScore + bodyCopyShiftScore));
  const significanceTier: SignificanceTier =
    significanceScore >= 0.65 ? "HIGH" : significanceScore >= 0.35 ? "MEDIUM" : "LOW";

  const activeDrivers = [
    ctaShiftScore > 0 ? `CTA shift (${ctaShiftScore})` : null,
    headlineShiftScore > 0 ? `headline shift (${headlineShiftScore})` : null,
    themeShiftScore > 0 ? `positioning theme shift (${themeShiftScore})` : null,
    metadataShiftScore > 0 ? `metadata/canonical shift (${metadataShiftScore})` : null,
    bodyCopyShiftScore > 0 ? `body copy shift (${bodyCopyShiftScore})` : null,
  ].filter(Boolean);

  return {
    normalizedUrl: changeReport.normalizedUrl,
    significanceTier,
    significanceScore,
    drivers: {
      ctaShiftScore,
      headlineShiftScore,
      themeShiftScore,
      metadataShiftScore,
      bodyCopyShiftScore,
    },
    rationale: `Scored ${significanceTier} (${significanceScore}) driven by ${activeDrivers.join(", ")}.`,
    limitations: [
      "Significance reflects observable HTML/messaging delta magnitude only, not competitor conversion or revenue impact.",
    ],
  };
}
