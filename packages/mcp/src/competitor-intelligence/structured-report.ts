import { createHash } from "node:crypto";
import type { CompetitorInput, EvidenceFinding } from "./types.js";
import { assertEvidencePolicy } from "./evidence.js";
import { canonicalizeJson } from "./integrity.js";
import { normalizeFindingProvenance } from "./provenance-integrity.js";
import {
  buildCompetitorIntelligenceReport,
  type CompetitorIntelligenceReport,
  type IntelligenceHypothesis,
} from "./intelligence-report.js";
import { buildEvidenceGraph, type EvidenceGraph } from "./evidence-graph.js";
import type { CompetitorSnapshotHistory } from "./historical-snapshots.js";
import type { ChangeSignificanceScore } from "./change-significance.js";
import {
  deduplicateAndPrioritizeOpportunities,
  type DeduplicatedPrioritizationResult,
} from "./opportunity-dedup.js";
import type { OpportunityStrategicContext } from "./opportunity-prioritization.js";
import type { GoogleAdsLandingAlignmentReport } from "./google-ads-alignment.js";
import type { Ga4MeasurementGapReport } from "./ga4-measurement-gaps.js";
import type { GtmImplementationObservationReport } from "./gtm-observations.js";
import type { GscOpportunitiesReport } from "./gsc-opportunities.js";
import {
  generateExplainableRecommendations,
  type ExplainableRecommendation,
} from "./recommendations.js";
import type { SourceCoverageInput } from "./source-coverage.js";
import type { FreshnessPolicyMap } from "./evidence-freshness.js";
import type { CrossSourceConsistencyOptions } from "./cross-source-consistency.js";

export interface ExecutiveIntelligenceReportInput {
  runId: string;
  generatedAt: string;
  referenceTime?: string;
  competitors: CompetitorInput[];
  findings: EvidenceFinding[];
  coverageInputs?: SourceCoverageInput[];
  freshnessPolicies?: Partial<FreshnessPolicyMap>;
  consistencyOptions?: CrossSourceConsistencyOptions;
  hypotheses?: IntelligenceHypothesis[];
  opportunityContextByTitle?: Record<string, OpportunityStrategicContext>;
  snapshotHistories?: CompetitorSnapshotHistory[];
  changeSignificanceScores?: ChangeSignificanceScore[];
  googleAdsAlignments?: GoogleAdsLandingAlignmentReport[];
  ga4GapReports?: Ga4MeasurementGapReport[];
  gtmReports?: GtmImplementationObservationReport[];
  gscReports?: GscOpportunitiesReport[];
  warnings?: string[];
  unavailableSources?: Array<{ source: string; reason: string }>;
}

export interface ExecutiveIntelligenceReport {
  schemaVersion: "competitor-executive-report-v1.56";
  reportSha256: string;
  coreReport: CompetitorIntelligenceReport;
  evidenceGraph: EvidenceGraph;
  deduplicatedOpportunities: DeduplicatedPrioritizationResult;
  snapshotHistories: CompetitorSnapshotHistory[];
  changeSignificanceScores: ChangeSignificanceScore[];
  googleMarketingAnalysis: {
    googleAdsAlignments: GoogleAdsLandingAlignmentReport[];
    ga4GapReports: Ga4MeasurementGapReport[];
    gtmReports: GtmImplementationObservationReport[];
    gscReports: GscOpportunitiesReport[];
  };
  recommendations: ExplainableRecommendation[];
  summaryCounts: {
    verifiedObservations: number;
    publicObservations: number;
    thirdPartyEstimates: number;
    hypotheses: number;
    unknownFindings: number;
    unavailableSources: number;
    deduplicatedOpportunities: number;
    recommendationsTotal: number;
    recommendationsP1: number;
    verifiedActions: number;
    hypothesisExperiments: number;
  };
  limitations: string[];
}

/**
 * Assembles an end-to-end structured executive & technical competitor intelligence report
 * integrating evidence quality, graph relationships, snapshot timelines, Google Marketing analyses,
 * deduplicated opportunities, and explainable recommendations.
 */
export function buildExecutiveIntelligenceReport(
  input: ExecutiveIntelligenceReportInput,
): ExecutiveIntelligenceReport {
  if (!input || typeof input !== "object") {
    throw new Error("Executive report input must be an object");
  }
  if (!Array.isArray(input.findings)) {
    throw new Error("Executive report findings must be an array");
  }
  const normalizedFindings = input.findings.map((finding) => {
    assertEvidencePolicy(finding);
    return normalizeFindingProvenance(finding);
  });

  const coreReport = buildCompetitorIntelligenceReport({
    runId: input.runId,
    generatedAt: input.generatedAt,
    referenceTime: input.referenceTime,
    competitors: input.competitors,
    findings: normalizedFindings,
    coverageInputs: input.coverageInputs,
    freshnessPolicies: input.freshnessPolicies,
    consistencyOptions: input.consistencyOptions,
    hypotheses: input.hypotheses,
    warnings: input.warnings,
    unavailableSources: input.unavailableSources,
  });

  const deduplicatedOpportunities = deduplicateAndPrioritizeOpportunities(
    coreReport.opportunities,
    normalizedFindings,
    {
      referenceTime: coreReport.referenceTime,
      freshnessPolicies: input.freshnessPolicies,
      contextByTitle: input.opportunityContextByTitle,
    },
  );

  const evidenceGraph = buildEvidenceGraph(
    normalizedFindings,
    deduplicatedOpportunities.deduplicatedOpportunities.map(d => d.canonical),
  );

  const snapshotHistories = [...(input.snapshotHistories ?? [])].sort((a, b) =>
    a.normalizedUrl.localeCompare(b.normalizedUrl),
  );
  const changeSignificanceScores = [...(input.changeSignificanceScores ?? [])].sort((a, b) =>
    b.significanceScore - a.significanceScore || a.normalizedUrl.localeCompare(b.normalizedUrl),
  );

  const googleAdsAlignments = [...(input.googleAdsAlignments ?? [])];
  const ga4GapReports = [...(input.ga4GapReports ?? [])];
  const gtmReports = [...(input.gtmReports ?? [])];
  const gscReports = [...(input.gscReports ?? [])];

  const recommendations = generateExplainableRecommendations({
    prioritizedOpportunities: deduplicatedOpportunities.prioritized,
    googleAdsAlignments,
    ga4GapReports,
    gtmReports,
    gscReports,
    findings: normalizedFindings,
    referenceTime: coreReport.referenceTime,
    freshnessPolicies: input.freshnessPolicies,
  });

  const limitations = [...new Set([
    ...coreReport.limitations,
    ...snapshotHistories.flatMap(h => h.limitations),
    ...changeSignificanceScores.flatMap(s => s.limitations),
    ...googleAdsAlignments.flatMap(a => a.limitations),
    ...ga4GapReports.flatMap(g => g.limitations),
    ...gtmReports.flatMap(g => g.limitations),
    ...gscReports.flatMap(g => g.limitations),
  ])];

  const summaryCounts = {
    verifiedObservations: coreReport.verifiedObservations.length,
    publicObservations: coreReport.publicObservations.length,
    thirdPartyEstimates: coreReport.thirdPartyEstimates.length,
    hypotheses: coreReport.hypotheses.length,
    unknownFindings: coreReport.unknowns.findings.length,
    unavailableSources: coreReport.unknowns.unavailableSources.length,
    deduplicatedOpportunities: deduplicatedOpportunities.deduplicatedCount,
    recommendationsTotal: recommendations.length,
    recommendationsP1: recommendations.filter(r => r.priorityTier === "P1").length,
    verifiedActions: recommendations.filter(r => r.classification === "VERIFIED_ACTION").length,
    hypothesisExperiments: recommendations.filter(r => r.classification === "HYPOTHESIS_EXPERIMENT").length,
  };

  const unsignedBody = {
    schemaVersion: "competitor-executive-report-v1.56" as const,
    coreReport,
    evidenceGraph,
    deduplicatedOpportunities,
    snapshotHistories,
    changeSignificanceScores,
    googleMarketingAnalysis: {
      googleAdsAlignments,
      ga4GapReports,
      gtmReports,
      gscReports,
    },
    recommendations,
    summaryCounts,
    limitations,
  };

  const reportSha256 = createHash("sha256")
    .update(canonicalizeJson(unsignedBody), "utf8")
    .digest("hex");

  return {
    ...unsignedBody,
    reportSha256,
  };
}
