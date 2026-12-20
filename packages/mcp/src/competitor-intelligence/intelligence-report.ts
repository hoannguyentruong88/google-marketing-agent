import type { CompetitorInput, Confidence, EvidenceFinding, Opportunity } from "./types.js";
import { assertEvidencePolicy, assertNoUnsupportedCompetitorKpiClaim } from "./evidence.js";
import { buildOpportunityMatrix } from "./compare.js";
import { computeEvidenceRecordSha256, computeEvidenceSetSha256 } from "./integrity.js";
import { normalizeFindingProvenance, parseStrictIsoTimestamp } from "./provenance-integrity.js";
import { scoreFindingsCoverage, scoreSourceCoverage, type SourceCoverageInput, type SourceCoverageReport } from "./source-coverage.js";
import { summarizeEvidenceFreshness, type EvidenceFreshnessSummary, type FreshnessPolicyMap } from "./evidence-freshness.js";
import { evaluateCrossSourceConsistency, type CrossSourceConsistencyOptions, type CrossSourceConsistencyReport } from "./cross-source-consistency.js";
import { calibrateEvidenceConfidence, type CalibratedConfidenceResult } from "./confidence-calibration.js";

export interface IntelligenceHypothesis {
  id: string;
  statement: string;
  supportingEvidenceIds: string[];
  validationStep: string;
  confidence: Confidence;
}

export interface IntelligenceEvidenceReference {
  id: string;
  category: string;
  scope: EvidenceFinding["scope"];
  sourcePlane: EvidenceFinding["sourcePlane"];
  evidenceClass: EvidenceFinding["evidenceClass"];
  sourceName: string;
  sourceUrl?: string;
  observedAt: string;
  claim: string;
  confidence: Confidence;
  recordSha256: string;
  provenance: EvidenceFinding["provenance"] | null;
  limitations: string[];
}

export interface CompetitorIntelligenceReportInput {
  runId: string;
  generatedAt: string;
  referenceTime?: string;
  competitors: CompetitorInput[];
  findings: EvidenceFinding[];
  coverageInputs?: SourceCoverageInput[];
  freshnessPolicies?: Partial<FreshnessPolicyMap>;
  consistencyOptions?: CrossSourceConsistencyOptions;
  hypotheses?: IntelligenceHypothesis[];
  warnings?: string[];
  unavailableSources?: Array<{ source: string; reason: string }>;
}

export interface CompetitorIntelligenceReport {
  schemaVersion: "competitor-intelligence-report-v1.40";
  runId: string;
  generatedAt: string;
  referenceTime: string;
  competitors: CompetitorInput[];
  evidenceSetSha256: string;
  verifiedObservations: IntelligenceEvidenceReference[];
  publicObservations: IntelligenceEvidenceReference[];
  thirdPartyEstimates: IntelligenceEvidenceReference[];
  hypotheses: IntelligenceHypothesis[];
  unknowns: {
    findings: IntelligenceEvidenceReference[];
    unavailableSources: Array<{ source: string; reason: string }>;
  };
  opportunities: Opportunity[];
  confidence: CalibratedConfidenceResult;
  freshness: EvidenceFreshnessSummary;
  coverage: SourceCoverageReport;
  consistency: CrossSourceConsistencyReport;
  warnings: string[];
  limitations: string[];
  prohibitedMetricsPolicy: string;
}

const PROHIBITED_METRICS_NOTICE =
  "This report does not fabricate or infer competitor Google Ads spend, budget, CPA, ROAS, revenue, conversion rate, or internal bidding strategy from public signals.";

function toEvidenceReference(finding: EvidenceFinding): IntelligenceEvidenceReference {
  return {
    id: finding.id,
    category: finding.category,
    scope: finding.scope,
    sourcePlane: finding.sourcePlane,
    evidenceClass: finding.evidenceClass,
    sourceName: finding.sourceName,
    ...(finding.sourceUrl ? { sourceUrl: finding.sourceUrl } : {}),
    observedAt: finding.observedAt,
    claim: finding.claim,
    confidence: finding.confidence,
    recordSha256: computeEvidenceRecordSha256(finding),
    provenance: finding.provenance ? { ...finding.provenance } : null,
    limitations: [...finding.limitations],
  };
}

/**
 * Generates a structured competitor intelligence report with full evidence traceability,
 * calibrated confidence, freshness, coverage, cross-source consistency, and strict
 * separation between verified observations, public observations, third-party estimates,
 * hypotheses, and unknowns.
 */
export function buildCompetitorIntelligenceReport(
  input: CompetitorIntelligenceReportInput,
): CompetitorIntelligenceReport {
  if (!input || typeof input !== "object") {
    throw new Error("Report input must be an object");
  }
  if (typeof input.runId !== "string" || !input.runId.trim()) {
    throw new Error("Report runId must be a non-empty string");
  }
  const parsedGeneratedAt = parseStrictIsoTimestamp(input.generatedAt);
  if (!parsedGeneratedAt.ok) {
    throw new Error(`Invalid generatedAt timestamp: ${parsedGeneratedAt.reason}`);
  }
  const referenceTimeRaw = input.referenceTime ?? parsedGeneratedAt.iso;
  const parsedRefTime = parseStrictIsoTimestamp(referenceTimeRaw);
  if (!parsedRefTime.ok) {
    throw new Error(`Invalid referenceTime timestamp: ${parsedRefTime.reason}`);
  }
  if (!Array.isArray(input.findings)) {
    throw new Error("Report findings must be an array");
  }

  const seenIds = new Set<string>();
  const normalizedFindings: EvidenceFinding[] = [];
  for (const rawFinding of input.findings) {
    if (seenIds.has(rawFinding.id)) {
      throw new Error(`Duplicate evidence finding id in report: ${rawFinding.id}`);
    }
    seenIds.add(rawFinding.id);
    assertEvidencePolicy(rawFinding);
    normalizedFindings.push(normalizeFindingProvenance(rawFinding));
  }

  const explicitHypotheses: IntelligenceHypothesis[] = [];
  for (const h of input.hypotheses ?? []) {
    if (!h.id?.trim() || !h.statement?.trim() || !h.validationStep?.trim()) {
      throw new Error("Each hypothesis must include non-empty id, statement, and validationStep");
    }
    assertNoUnsupportedCompetitorKpiClaim(h.statement);
    for (const refId of h.supportingEvidenceIds) {
      if (!seenIds.has(refId)) {
        throw new Error(`Hypothesis ${h.id} references unknown evidence ID: ${refId}`);
      }
    }
    explicitHypotheses.push({
      id: h.id.trim(),
      statement: h.statement.trim(),
      supportingEvidenceIds: [...new Set(h.supportingEvidenceIds)].sort((a, b) => a.localeCompare(b)),
      validationStep: h.validationStep.trim(),
      confidence: h.confidence,
    });
  }

  const refs = normalizedFindings.map(toEvidenceReference);
  const verifiedObservations = refs.filter(r => r.evidenceClass === "VERIFIED");
  const publicObservations = refs.filter(r => r.evidenceClass === "PUBLIC_OBSERVATION");
  const thirdPartyEstimates = refs.filter(r => r.evidenceClass === "THIRD_PARTY_ESTIMATE");
  const unknownFindings = refs.filter(r => r.evidenceClass === "UNKNOWN");

  const inferenceHypotheses: IntelligenceHypothesis[] = normalizedFindings
    .filter(f => f.evidenceClass === "INFERENCE")
    .map(f => ({
      id: `inference:${f.id}`,
      statement: f.claim,
      supportingEvidenceIds: [f.id],
      validationStep: "Verify this inference against primary customer or newly collected public evidence before acting.",
      confidence: "low",
    }));

  const hypotheses = [...explicitHypotheses, ...inferenceHypotheses].sort((a, b) => a.id.localeCompare(b.id));

  const coverage = input.coverageInputs
    ? scoreSourceCoverage(input.coverageInputs)
    : scoreFindingsCoverage(normalizedFindings);
  const freshness = summarizeEvidenceFreshness(normalizedFindings, parsedRefTime.iso, input.freshnessPolicies);
  const consistency = evaluateCrossSourceConsistency(normalizedFindings, input.consistencyOptions);
  const confidence = calibrateEvidenceConfidence(normalizedFindings, {
    referenceTime: parsedRefTime.iso,
    freshnessPolicies: input.freshnessPolicies,
    hasCrossSourceConflict: consistency.overallStatus === "CONFLICTS_DETECTED",
  });
  const opportunities = buildOpportunityMatrix(normalizedFindings);

  const unavailableSources = [...(input.unavailableSources ?? [])];
  const warnings = [...(input.warnings ?? [])];
  const limitations = [...new Set([
    PROHIBITED_METRICS_NOTICE,
    ...coverage.limitations,
    ...freshness.limitations,
    ...consistency.limitations,
    ...confidence.limitations,
  ])];

  return {
    schemaVersion: "competitor-intelligence-report-v1.40",
    runId: input.runId.trim(),
    generatedAt: parsedGeneratedAt.iso,
    referenceTime: parsedRefTime.iso,
    competitors: [...input.competitors],
    evidenceSetSha256: computeEvidenceSetSha256(normalizedFindings),
    verifiedObservations,
    publicObservations,
    thirdPartyEstimates,
    hypotheses,
    unknowns: {
      findings: unknownFindings,
      unavailableSources,
    },
    opportunities,
    confidence,
    freshness,
    coverage,
    consistency,
    warnings,
    limitations,
    prohibitedMetricsPolicy: PROHIBITED_METRICS_NOTICE,
  };
}

function escapeMd(value: unknown): string {
  return String(value ?? "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "")
    .replace(/([\\`*_{}\[\]()#+.!|<>])/g, "\\$1");
}

/** Renders a structured V1.40 report into safe Markdown with separated fact vs. hypothesis sections. */
export function renderIntelligenceReportMarkdown(report: CompetitorIntelligenceReport): string {
  const lines: string[] = [
    "# Structured Competitor Intelligence Report",
    "",
    `- Run ID: ${escapeMd(report.runId)}`,
    `- Generated At: ${escapeMd(report.generatedAt)}`,
    `- Reference Time: ${escapeMd(report.referenceTime)}`,
    `- Evidence Set SHA-256: ${report.evidenceSetSha256}`,
    `- Calibrated Confidence: ${escapeMd(report.confidence.calibratedConfidence)} (independent sources: ${report.confidence.independentSourceCount}, duplicates suppressed: ${report.confidence.duplicateRecordCount})`,
    `- Freshness: ${escapeMd(report.freshness.overallStatus)} (fresh: ${report.freshness.counts.fresh}, aging: ${report.freshness.counts.aging}, stale: ${report.freshness.counts.stale}, unknown: ${report.freshness.counts.unknown})`,
    `- Coverage: ${escapeMd(report.coverage.overallStatus)} (score: ${report.coverage.overallScore ?? "unknown"})`,
    `- Cross-Source Consistency: ${escapeMd(report.consistency.overallStatus)}`,
    "",
    "## Verified Customer Observations",
    "",
  ];
  if (report.verifiedObservations.length === 0) {
    lines.push("None.");
  } else {
    for (const item of report.verifiedObservations) {
      lines.push(`- [${escapeMd(item.id)}] (${escapeMd(item.sourceName)}, ${escapeMd(item.observedAt)}): ${escapeMd(item.claim)}`);
    }
  }

  lines.push("", "## Public Competitor Observations", "");
  if (report.publicObservations.length === 0) {
    lines.push("None.");
  } else {
    for (const item of report.publicObservations) {
      lines.push(`- [${escapeMd(item.id)}] (${escapeMd(item.sourceName)}, ${escapeMd(item.observedAt)}): ${escapeMd(item.claim)}`);
    }
  }

  lines.push("", "## Hypotheses and Inferences (Requires Validation)", "");
  if (report.hypotheses.length === 0) {
    lines.push("None.");
  } else {
    for (const h of report.hypotheses) {
      lines.push(`- [${escapeMd(h.id)}] (${escapeMd(h.confidence)}): ${escapeMd(h.statement)} | Evidence: ${h.supportingEvidenceIds.map(escapeMd).join(", ")} | Next validation: ${escapeMd(h.validationStep)}`);
    }
  }

  lines.push("", "## Unknowns and Unavailable Sources", "");
  if (report.unknowns.findings.length === 0 && report.unknowns.unavailableSources.length === 0) {
    lines.push("None.");
  } else {
    for (const u of report.unknowns.findings) {
      lines.push(`- [${escapeMd(u.id)}] ${escapeMd(u.claim)}`);
    }
    for (const s of report.unknowns.unavailableSources) {
      lines.push(`- Unavailable source: ${escapeMd(s.source)} — ${escapeMd(s.reason)}`);
    }
  }

  lines.push("", "## Limitations and Guardrails", "");
  for (const lim of report.limitations) {
    lines.push(`- ${escapeMd(lim)}`);
  }

  return lines.join("\n");
}
