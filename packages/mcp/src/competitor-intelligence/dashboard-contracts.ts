import type { Confidence, EvidenceClass, SourcePlane } from "./types.js";
import type { CoverageStatus } from "./source-coverage.js";
import type { FreshnessStatus } from "./evidence-freshness.js";
import type { SignificanceTier } from "./change-significance.js";
import type { PriorityTier } from "./opportunity-prioritization.js";
import type { RecommendationChannel, RecommendationClassification } from "./recommendations.js";
import type { ExecutiveIntelligenceReport } from "./structured-report.js";
import { parseStrictIsoTimestamp } from "./provenance-integrity.js";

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

const VALID_CONFIDENCE = new Set(["high", "medium", "low"]);
const VALID_COVERAGE = new Set(["complete", "partial", "unknown"]);
const VALID_FRESHNESS = new Set(["fresh", "aging", "stale", "unknown"]);
const VALID_CONSISTENCY = new Set(["CONSISTENT", "CONFLICTS_DETECTED", "INCOMPLETE"]);
const VALID_SCOPE = new Set(["competitor", "customer", "market"]);
const VALID_SOURCE_PLANE = new Set([
  "CUSTOMER_GOOGLE_ACCOUNT",
  "PUBLIC_COMPETITOR",
  "THIRD_PARTY_PROVIDER",
  "USER_SUPPLIED",
]);
const VALID_EVIDENCE_CLASS = new Set([
  "VERIFIED",
  "PUBLIC_OBSERVATION",
  "THIRD_PARTY_ESTIMATE",
  "INFERENCE",
  "UNKNOWN",
]);
const VALID_CHANNEL = new Set(["google_ads", "ga4", "gtm", "gsc", "landing_page", "cross_channel"]);
const VALID_PRIORITY = new Set(["P1", "P2", "P3"]);
const VALID_CLASSIFICATION = new Set(["VERIFIED_ACTION", "HYPOTHESIS_EXPERIMENT"]);
const VALID_CHANGE_STATUS = new Set(["INITIAL", "UNCHANGED", "NOISE_ONLY", "MEANINGFUL_CHANGE"]);
const VALID_SIGNIFICANCE = new Set(["HIGH", "MEDIUM", "LOW", "NONE"]);
const SHA256_RE = /^[a-f0-9]{64}$/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isNonNegativeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

/**
 * Strictly validates a dashboard data contract at runtime before serialization or UI ingestion.
 */
export function validateDashboardContract(contract: unknown): DashboardContractValidation {
  if (!isPlainObject(contract)) {
    return { status: "INVALID", reason: "Dashboard contract must be a plain object" };
  }
  const c = contract as Partial<CompetitorDashboardContract>;
  if (c.schemaVersion !== "competitor-dashboard-contract-v1.58") {
    return { status: "INVALID", reason: "Unsupported dashboard contract schemaVersion" };
  }
  if (!isNonEmptyString(c.runId)) {
    return { status: "INVALID", reason: "Dashboard contract requires non-empty runId" };
  }
  if (typeof c.generatedAt !== "string" || !parseStrictIsoTimestamp(c.generatedAt).ok) {
    return { status: "INVALID", reason: "Dashboard contract generatedAt must be a strict ISO 8601 timestamp" };
  }
  if (typeof c.referenceTime !== "string" || !parseStrictIsoTimestamp(c.referenceTime).ok) {
    return { status: "INVALID", reason: "Dashboard contract referenceTime must be a strict ISO 8601 timestamp" };
  }
  if (typeof c.reportSha256 !== "string" || !SHA256_RE.test(c.reportSha256)) {
    return { status: "INVALID", reason: "Dashboard contract reportSha256 is invalid" };
  }
  if (typeof c.evidenceSetSha256 !== "string" || !SHA256_RE.test(c.evidenceSetSha256)) {
    return { status: "INVALID", reason: "Dashboard contract evidenceSetSha256 is invalid" };
  }
  if (!isPlainObject(c.kpis)) {
    return { status: "INVALID", reason: "Dashboard contract requires kpis plain object" };
  }
  const k = c.kpis as Record<string, unknown>;
  const countFields = [
    "verifiedObservationCount",
    "publicObservationCount",
    "thirdPartyEstimateCount",
    "hypothesisCount",
    "unknownCount",
    "independentSourceCount",
    "suppressedDuplicateCount",
    "p1RecommendationCount",
    "totalRecommendationCount",
    "highSignificanceChangeCount",
  ];
  for (const field of countFields) {
    if (!isNonNegativeInteger(k[field])) {
      return { status: "INVALID", reason: `Dashboard contract kpis.${field} must be a non-negative integer` };
    }
  }
  if (!VALID_CONFIDENCE.has(String(k.calibratedConfidence))) {
    return { status: "INVALID", reason: "Dashboard contract kpis.calibratedConfidence is invalid" };
  }
  if (!VALID_COVERAGE.has(String(k.coverageStatus))) {
    return { status: "INVALID", reason: "Dashboard contract kpis.coverageStatus is invalid" };
  }
  if (
    k.coverageScore !== null &&
    (typeof k.coverageScore !== "number" || !Number.isFinite(k.coverageScore) || k.coverageScore < 0 || k.coverageScore > 1)
  ) {
    return { status: "INVALID", reason: "Dashboard contract coverageScore must be null or a finite number in [0, 1]" };
  }
  if (!VALID_FRESHNESS.has(String(k.freshnessStatus))) {
    return { status: "INVALID", reason: "Dashboard contract kpis.freshnessStatus is invalid" };
  }
  if (!VALID_CONSISTENCY.has(String(k.consistencyStatus))) {
    return { status: "INVALID", reason: "Dashboard contract kpis.consistencyStatus is invalid" };
  }
  if (!Array.isArray(c.evidenceTable) || !Array.isArray(c.recommendationCards) || !Array.isArray(c.timelineSeries)) {
    return { status: "INVALID", reason: "Dashboard contract requires evidenceTable, recommendationCards, and timelineSeries arrays" };
  }
  if (!Array.isArray(c.changeSignificanceSummary)) {
    return { status: "INVALID", reason: "Dashboard contract requires changeSignificanceSummary array" };
  }
  if (!Array.isArray(c.limitations) || c.limitations.some((l) => typeof l !== "string")) {
    return { status: "INVALID", reason: "Dashboard contract limitations must be an array of strings" };
  }

  for (let i = 0; i < c.evidenceTable.length; i++) {
    const row = c.evidenceTable[i] as unknown;
    if (!isPlainObject(row)) {
      return { status: "INVALID", reason: `Dashboard contract evidenceTable[${i}] must be a plain object` };
    }
    if (
      !isNonEmptyString(row.id) ||
      !isNonEmptyString(row.category) ||
      !VALID_SCOPE.has(String(row.scope)) ||
      !VALID_SOURCE_PLANE.has(String(row.sourcePlane)) ||
      !VALID_EVIDENCE_CLASS.has(String(row.evidenceClass)) ||
      !isNonEmptyString(row.sourceName) ||
      typeof row.observedAt !== "string" || !parseStrictIsoTimestamp(row.observedAt).ok ||
      !VALID_CONFIDENCE.has(String(row.confidence)) ||
      !VALID_COVERAGE.has(String(row.coverageStatus)) ||
      typeof row.recordSha256 !== "string" || !SHA256_RE.test(row.recordSha256)
    ) {
      return { status: "INVALID", reason: `Dashboard contract evidenceTable[${i}] has invalid fields` };
    }
  }

  for (let i = 0; i < c.recommendationCards.length; i++) {
    const card = c.recommendationCards[i] as unknown;
    if (!isPlainObject(card)) {
      return { status: "INVALID", reason: `Dashboard contract recommendationCards[${i}] must be a plain object` };
    }
    if (
      !isNonEmptyString(card.id) ||
      !VALID_CHANNEL.has(String(card.channel)) ||
      !VALID_PRIORITY.has(String(card.priorityTier)) ||
      !VALID_CLASSIFICATION.has(String(card.classification)) ||
      !isNonEmptyString(card.title) ||
      !VALID_CONFIDENCE.has(String(card.confidence)) ||
      !isNonNegativeInteger(card.evidenceCount) ||
      !isNonEmptyString(card.validationStep)
    ) {
      return { status: "INVALID", reason: `Dashboard contract recommendationCards[${i}] has invalid fields` };
    }
  }

  for (let i = 0; i < c.timelineSeries.length; i++) {
    const point = c.timelineSeries[i] as unknown;
    if (!isPlainObject(point)) {
      return { status: "INVALID", reason: `Dashboard contract timelineSeries[${i}] must be a plain object` };
    }
    if (
      !isNonEmptyString(point.normalizedUrl) ||
      !isNonEmptyString(point.snapshotId) ||
      typeof point.observedAt !== "string" || !parseStrictIsoTimestamp(point.observedAt).ok ||
      !VALID_CHANGE_STATUS.has(String(point.changeStatus)) ||
      typeof point.meaningfulContentSha256 !== "string" || !SHA256_RE.test(point.meaningfulContentSha256)
    ) {
      return { status: "INVALID", reason: `Dashboard contract timelineSeries[${i}] has invalid fields` };
    }
  }

  for (let i = 0; i < c.changeSignificanceSummary.length; i++) {
    const item = c.changeSignificanceSummary[i] as unknown;
    if (!isPlainObject(item)) {
      return { status: "INVALID", reason: `Dashboard contract changeSignificanceSummary[${i}] must be a plain object` };
    }
    if (
      !isNonEmptyString(item.normalizedUrl) ||
      !VALID_SIGNIFICANCE.has(String(item.significanceTier)) ||
      typeof item.significanceScore !== "number" ||
      !Number.isFinite(item.significanceScore) ||
      item.significanceScore < 0 ||
      item.significanceScore > 100
    ) {
      return { status: "INVALID", reason: `Dashboard contract changeSignificanceSummary[${i}] has invalid fields` };
    }
  }

  if (!isNonEmptyString(c.guardrailBanner)) {
    return { status: "INVALID", reason: "Dashboard contract requires explicit guardrailBanner" };
  }
  return { status: "VALID" };
}
