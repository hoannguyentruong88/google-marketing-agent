import type { ExplainableRecommendation } from "./recommendations.js";
import type { ExecutiveIntelligenceReport } from "./structured-report.js";
import { renderIntelligenceReportMarkdown } from "./intelligence-report.js";

const CSV_FORMULA_PREFIX = /^[\s\u0000-\u001f\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]*[=+@\-|\t]/;

function csvCell(value: unknown): string {
  const raw = String(value ?? "");
  const lines = raw.split(/\r\n|\r|\n/);
  const neutralized = lines
    .map((line) => (CSV_FORMULA_PREFIX.test(line) ? "'" + line : line))
    .join("\n");
  return '"' + neutralized.replaceAll('"', '""') + '"';
}

function escapeMd(value: unknown): string {
  return String(value ?? "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "")
    .replace(/([\\`*_{}\[\]()#+.!|<>])/g, "\\$1");
}

function sortKeysDeep(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      if (obj[key] !== undefined) sorted[key] = sortKeysDeep(obj[key]);
    }
    return sorted;
  }
  return value;
}

/** Exports an ExecutiveIntelligenceReport as deterministic canonical JSON with sorted object keys. */
export function exportReportAsCanonicalJson(report: ExecutiveIntelligenceReport): string {
  return JSON.stringify(sortKeysDeep(report), null, 2);
}

/**
 * Exports an ExecutiveIntelligenceReport as NDJSON (newline-delimited JSON) for streaming
 * or data-warehouse ingestion (BigQuery, Snowflake, log pipelines).
 */
export function exportReportAsNdjson(report: ExecutiveIntelligenceReport): string {
  const lines: string[] = [];
  lines.push(JSON.stringify({
    recordType: "report_header",
    schemaVersion: report.schemaVersion,
    runId: report.coreReport.runId,
    generatedAt: report.coreReport.generatedAt,
    referenceTime: report.coreReport.referenceTime,
    reportSha256: report.reportSha256,
    evidenceSetSha256: report.coreReport.evidenceSetSha256,
    summaryCounts: report.summaryCounts,
  }));

  const allEvidence = [
    ...report.coreReport.verifiedObservations,
    ...report.coreReport.publicObservations,
    ...report.coreReport.thirdPartyEstimates,
    ...report.coreReport.unknowns.findings,
  ].sort((a, b) => a.id.localeCompare(b.id));

  for (const ev of allEvidence) {
    lines.push(JSON.stringify({ recordType: "evidence", ...ev }));
  }

  for (const rec of report.recommendations) {
    lines.push(JSON.stringify({ recordType: "recommendation", ...rec }));
  }

  for (const lim of report.limitations) {
    lines.push(JSON.stringify({ recordType: "limitation", text: lim }));
  }

  return lines.join("\n");
}

/**
 * Exports explainable recommendations to RFC 4180 CSV with strict spreadsheet formula neutralization.
 */
export function exportRecommendationsToCsv(recommendations: ExplainableRecommendation[]): string {
  const header = [
    "id",
    "channel",
    "priorityTier",
    "classification",
    "title",
    "action",
    "confidence",
    "evidenceIds",
    "sourceReferences",
    "validationStep",
    "limitations",
  ];
  const rows = recommendations.map(r => [
    r.id,
    r.channel,
    r.priorityTier,
    r.classification,
    r.title,
    r.action,
    r.confidence,
    r.evidenceIds.join("; "),
    r.sourceReferences.join("; "),
    r.validationStep,
    r.limitations.join("; "),
  ]);
  return [header, ...rows].map(row => row.map(csvCell).join(",")).join("\n");
}

/**
 * Exports an ExecutiveIntelligenceReport as safe, escaped Markdown combining core evidence
 * sections, graph summary, snapshot timelines, and separated recommendations.
 */
export function exportExecutiveMarkdown(report: ExecutiveIntelligenceReport): string {
  const sections: string[] = [
    renderIntelligenceReportMarkdown(report.coreReport),
    "",
    "## Evidence Graph & Integrity Summary",
    "",
    `- Report SHA-256: ${report.reportSha256}`,
    `- Graph SHA-256: ${report.evidenceGraph.graphSha256}`,
    `- Sources: ${report.evidenceGraph.summary.sourceCount} | Evidence nodes: ${report.evidenceGraph.summary.evidenceCount} | Duplicate edges: ${report.evidenceGraph.summary.duplicateEdgeCount} | Corroborations: ${report.evidenceGraph.summary.corroborationEdgeCount} | Conflicts: ${report.evidenceGraph.summary.conflictEdgeCount}`,
    "",
    "## Recommendations (Separated by Classification)",
    "",
  ];

  if (report.recommendations.length === 0) {
    sections.push("None.");
  } else {
    for (const rec of report.recommendations) {
      sections.push(
        `- [${escapeMd(rec.priorityTier)}] [${escapeMd(rec.classification)}] (${escapeMd(rec.channel)}, confidence: ${escapeMd(rec.confidence)}) ${escapeMd(rec.title)} — ${escapeMd(rec.action)} | Validation: ${escapeMd(rec.validationStep)}`,
      );
    }
  }

  return sections.join("\n");
}
