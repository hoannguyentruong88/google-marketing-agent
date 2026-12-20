import type { Confidence, EvidenceClass, SourcePlane } from "./types.js";
import type { CoverageStatus } from "./source-coverage.js";
import type { FreshnessStatus } from "./evidence-freshness.js";
import type { SignificanceTier } from "./change-significance.js";
import type { PriorityTier } from "./opportunity-prioritization.js";
import type { RecommendationChannel, RecommendationClassification } from "./recommendations.js";
import type { ExecutiveIntelligenceReport } from "./structured-report.js";

export interface DashboardTimelinePoint {
  normalizedUrl: string;
  snapshotId: string;
  observedAt: string;
  changeStatus: "INITIAL" | "UNCHANGED" | "NOISE_ONLY" | "MEANINGFUL_CHANGE";
  meaningfulContentSha256: string;
}

export interface DashboardEvidenceRow {
  id: string;
  category: string;
  scope: "competitor" | "customer" | "market";
  sourcePlane: SourcePlane;
  evidenceClass: EvidenceClass;
  sourceName: string;
  observedAt: string;
  confidence: Confidence;
  coverageStatus: CoverageStatus;
  recordSha256: string;
}

export interface DashboardRecommendationCard {
  id: string;
  channel: RecommendationChannel;
  priorityTier: PriorityTier;
  classification: RecommendationClassification;
  title: string;
  confidence: Confidence;
  evidenceCount: number;
  validationStep: string;
}

export interface CompetitorDashboardContract {
  schemaVersion: "competitor-dashboard-contract-v1.58";
  runId: string;
  generatedAt: string;
  referenceTime: string;
  reportSha256: string;
  evidenceSetSha256: string;
  kpis: {
    verifiedObservationCount: number;
    publicObservationCount: number;
    thirdPartyEstimateCount: number;
    hypothesisCount: number;
    unknownCount: number;
    independentSourceCount: number;
    suppressedDuplicateCount: number;
    calibratedConfidence: Confidence;
    coverageStatus: CoverageStatus;
    coverageScore: number | null;
    freshnessStatus: FreshnessStatus;
    consistencyStatus: "CONSISTENT" | "CONFLICTS_DETECTED" | "INCOMPLETE";
    p1RecommendationCount: number;
    totalRecommendationCount: number;
    highSignificanceChangeCount: number;
  };
  timelineSeries: DashboardTimelinePoint[];
  changeSignificanceSummary: Array<{
    normalizedUrl: string;
    significanceTier: SignificanceTier;
    significanceScore: number;
  }>;
  evidenceTable: DashboardEvidenceRow[];
  recommendationCards: DashboardRecommendationCard[];
  guardrailBanner: string;
  limitations: string[];
}

export type DashboardContractValidation =
  | { status: "VALID" }
  | { status: "INVALID"; reason: string };

/**
 * Projects an ExecutiveIntelligenceReport into a deterministic, UI/BI dashboard-ready JSON contract.
 */
export function buildDashboardContract(
  report: ExecutiveIntelligenceReport,
): CompetitorDashboardContract {
  const core = report.coreReport;

  const allEvidenceRefs = [
    ...core.verifiedObservations,
    ...core.publicObservations,
    ...core.thirdPartyEstimates,
    ...core.unknowns.findings,
  ].sort((a, b) => a.id.localeCompare(b.id));

  const evidenceTable: DashboardEvidenceRow[] = allEvidenceRefs.map(ref => ({
    id: ref.id,
    category: ref.category,
    scope: ref.scope,
    sourcePlane: ref.sourcePlane,
    evidenceClass: ref.evidenceClass,
    sourceName: ref.sourceName,
    observedAt: ref.observedAt,
    confidence: ref.confidence,
    coverageStatus: ref.provenance?.coverageStatus ?? "unknown",
    recordSha256: ref.recordSha256,
  }));

  const timelineSeries: DashboardTimelinePoint[] = [];
  for (const history of report.snapshotHistories) {
    const transitionByTo = new Map(history.transitions.map(t => [t.toSnapshotId, t.changeReport.status]));
    for (const entry of history.entries) {
      timelineSeries.push({
        normalizedUrl: entry.normalizedUrl,
        snapshotId: entry.snapshotId,
        observedAt: entry.observedAt,
        changeStatus: transitionByTo.get(entry.snapshotId) ?? "INITIAL",
        meaningfulContentSha256: entry.meaningfulContentSha256,
      });
    }
  }
  timelineSeries.sort((a, b) =>
    a.normalizedUrl.localeCompare(b.normalizedUrl) ||
    a.observedAt.localeCompare(b.observedAt) ||
    a.snapshotId.localeCompare(b.snapshotId),
  );

  const recommendationCards: DashboardRecommendationCard[] = report.recommendations.map(rec => ({
    id: rec.id,
    channel: rec.channel,
    priorityTier: rec.priorityTier,
    classification: rec.classification,
    title: rec.title,
    confidence: rec.confidence,
    evidenceCount: rec.evidenceIds.length,
    validationStep: rec.validationStep,
  }));

  return {
    schemaVersion: "competitor-dashboard-contract-v1.58",
    runId: core.runId,
    generatedAt: core.generatedAt,
    referenceTime: core.referenceTime,
    reportSha256: report.reportSha256,
    evidenceSetSha256: core.evidenceSetSha256,
    kpis: {
      verifiedObservationCount: core.verifiedObservations.length,
      publicObservationCount: core.publicObservations.length,
      thirdPartyEstimateCount: core.thirdPartyEstimates.length,
      hypothesisCount: core.hypotheses.length,
      unknownCount: core.unknowns.findings.length + core.unknowns.unavailableSources.length,
      independentSourceCount: core.confidence.independentSourceCount,
      suppressedDuplicateCount: core.confidence.duplicateRecordCount,
      calibratedConfidence: core.confidence.calibratedConfidence,
      coverageStatus: core.coverage.overallStatus,
      coverageScore: core.coverage.overallScore,
      freshnessStatus: core.freshness.overallStatus,
      consistencyStatus: core.consistency.overallStatus,
      p1RecommendationCount: report.summaryCounts.recommendationsP1,
      totalRecommendationCount: report.summaryCounts.recommendationsTotal,
      highSignificanceChangeCount: report.changeSignificanceScores.filter(s => s.significanceTier === "HIGH").length,
    },
    timelineSeries,
    changeSignificanceSummary: report.changeSignificanceScores.map(s => ({
      normalizedUrl: s.normalizedUrl,
      significanceTier: s.significanceTier,
      significanceScore: s.significanceScore,
    })),
    evidenceTable,
    recommendationCards,
    guardrailBanner: core.prohibitedMetricsPolicy,
    limitations: [...report.limitations],
  };
}

/**
 * Strictly validates a dashboard data contract at runtime before serialization or UI ingestion.
 */
export function validateDashboardContract(contract: unknown): DashboardContractValidation {
  if (!contract || typeof contract !== "object" || Array.isArray(contract)) {
    return { status: "INVALID", reason: "Dashboard contract must be a plain object" };
  }
  const c = contract as Partial<CompetitorDashboardContract>;
  if (c.schemaVersion !== "competitor-dashboard-contract-v1.58") {
    return { status: "INVALID", reason: "Unsupported dashboard contract schemaVersion" };
  }
  if (typeof c.runId !== "string" || !c.runId.trim()) {
    return { status: "INVALID", reason: "Dashboard contract requires non-empty runId" };
  }
  if (typeof c.reportSha256 !== "string" || !/^[a-f0-9]{64}$/.test(c.reportSha256)) {
    return { status: "INVALID", reason: "Dashboard contract reportSha256 is invalid" };
  }
  if (typeof c.evidenceSetSha256 !== "string" || !/^[a-f0-9]{64}$/.test(c.evidenceSetSha256)) {
    return { status: "INVALID", reason: "Dashboard contract evidenceSetSha256 is invalid" };
  }
  if (!c.kpis || typeof c.kpis !== "object") {
    return { status: "INVALID", reason: "Dashboard contract requires kpis object" };
  }
  if (c.kpis.coverageScore !== null && (typeof c.kpis.coverageScore !== "number" || c.kpis.coverageScore < 0 || c.kpis.coverageScore > 1)) {
    return { status: "INVALID", reason: "Dashboard contract coverageScore must be null or a number in [0, 1]" };
  }
  if (!Array.isArray(c.evidenceTable) || !Array.isArray(c.recommendationCards) || !Array.isArray(c.timelineSeries)) {
    return { status: "INVALID", reason: "Dashboard contract requires evidenceTable, recommendationCards, and timelineSeries arrays" };
  }
  if (typeof c.guardrailBanner !== "string" || !c.guardrailBanner.trim()) {
    return { status: "INVALID", reason: "Dashboard contract requires explicit guardrailBanner" };
  }
  return { status: "VALID" };
}
