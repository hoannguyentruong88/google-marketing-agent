import { createHash } from "node:crypto";
import type { ExplainableRecommendation } from "./recommendations.js";
import type { ExecutiveIntelligenceReport } from "./structured-report.js";
import { renderIntelligenceReportMarkdown } from "./intelligence-report.js";
import { canonicalizeJson } from "./integrity.js";
import { redactString, redactValue } from "../core/redaction.js";

const CSV_FORMULA_PREFIX = /^[\s\u0000-\u001f\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]*[=+@\-|\t]/;
const REDACTED_INTEGRITY_NOTE =
  "Export was redacted; originalReportSha256 applies to pre-redaction source and will not match redacted export bytes.";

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

function isExportableReportObject(value: unknown): value is ExecutiveIntelligenceReport {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const r = value as Record<string, unknown>;
  return (
    typeof r.schemaVersion === "string" &&
    !!r.coreReport &&
    typeof r.coreReport === "object" &&
    !!r.evidenceGraph &&
    typeof r.evidenceGraph === "object" &&
    Array.isArray(r.recommendations) &&
    Array.isArray(r.limitations)
  );
}

/**
 * Exports an ExecutiveIntelligenceReport as deterministic canonical JSON with sorted object keys.
 * Clean reports are preserved bit-for-bit; redacted exports explicitly annotate original vs sanitized digests.
 */
export function exportReportAsCanonicalJson(report: ExecutiveIntelligenceReport): string {
  const rv = redactValue(report, { boundary: "report_export" });
  if (!rv.redacted) {
    return JSON.stringify(sortKeysDeep(report), null, 2);
  }
  if (rv.value && typeof rv.value === "object" && !Array.isArray(rv.value)) {
    const sanitizedBody = rv.value as Record<string, unknown>;
    const sanitizedExportSha256 = createHash("sha256")
      .update(canonicalizeJson(sanitizedBody), "utf8")
      .digest("hex");
    return JSON.stringify(
      sortKeysDeep({
        ...sanitizedBody,
        redactionApplied: true,
        originalReportSha256: report.reportSha256,
        sanitizedExportSha256,
        integrityNote: REDACTED_INTEGRITY_NOTE,
      }),
      null,
      2,
    );
  }
  return JSON.stringify(
    sortKeysDeep({
      redactionApplied: true,
      originalReportSha256: report.reportSha256,
      integrityNote: REDACTED_INTEGRITY_NOTE,
      value: rv.value,
    }),
    null,
    2,
  );
}

/**
 * Exports an ExecutiveIntelligenceReport as NDJSON (newline-delimited JSON) for streaming
 * or data-warehouse ingestion (BigQuery, Snowflake, log pipelines).
 */
export function exportReportAsNdjson(report: ExecutiveIntelligenceReport): string {
  const rv = redactValue(report, { boundary: "report_export" });
  const target = rv.redacted ? rv.value : report;

  if (!isExportableReportObject(target)) {
    return JSON.stringify({
      recordType: "report_header",
      redactionApplied: true,
      originalReportSha256: report.reportSha256,
      integrityNote: REDACTED_INTEGRITY_NOTE,
      value: typeof target === "string" ? target : "[REDACTED:SANITIZATION_ERROR]",
    });
  }

  const lines: string[] = [];
  const headerRecord: Record<string, unknown> = {
    recordType: "report_header",
    schemaVersion: target.schemaVersion,
    runId: target.coreReport.runId,
    generatedAt: target.coreReport.generatedAt,
    referenceTime: target.coreReport.referenceTime,
    reportSha256: target.reportSha256,
    evidenceSetSha256: target.coreReport.evidenceSetSha256,
    summaryCounts: target.summaryCounts,
  };
  if (rv.redacted) {
    headerRecord.redactionApplied = true;
    headerRecord.integrityNote = REDACTED_INTEGRITY_NOTE;
  }
  lines.push(JSON.stringify(headerRecord));

  const allEvidence = [
    ...(target.coreReport.verifiedObservations ?? []),
    ...(target.coreReport.publicObservations ?? []),
    ...(target.coreReport.thirdPartyEstimates ?? []),
    ...(target.coreReport.unknowns?.findings ?? []),
  ].sort((a, b) => String(a.id).localeCompare(String(b.id)));

  for (const ev of allEvidence) {
    lines.push(JSON.stringify({ recordType: "evidence", ...ev }));
  }

  for (const rec of target.recommendations) {
    lines.push(JSON.stringify({ recordType: "recommendation", ...rec }));
  }

  for (const lim of target.limitations) {
    lines.push(JSON.stringify({ recordType: "limitation", text: lim }));
  }

  return lines.join("\n");
}

/**
 * Exports explainable recommendations to RFC 4180 CSV with centralized secret redaction
 * applied prior to strict spreadsheet formula neutralization.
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

  const rv = redactValue(recommendations, { boundary: "report_export" });
  const safeList = rv.redacted ? rv.value : recommendations;

  if (!Array.isArray(safeList)) {
    const fallbackRow = [
      typeof safeList === "string" ? safeList : "[REDACTED:SANITIZATION_ERROR]",
      "",
      "",
      "",
      "",
      "",
      "",
      "",
      "",
      "",
      REDACTED_INTEGRITY_NOTE,
    ];
    return [header, fallbackRow].map((row) => row.map(csvCell).join(",")).join("\n");
  }

  const rows = safeList.map((r) => {
    if (!r || typeof r !== "object" || Array.isArray(r)) {
      return [typeof r === "string" ? r : "[REDACTED:SANITIZATION_ERROR]", "", "", "", "", "", "", "", "", "", ""];
    }
    const rec = r as ExplainableRecommendation;
    return [
      rec.id,
      rec.channel,
      rec.priorityTier,
      rec.classification,
      rec.title,
      rec.action,
      rec.confidence,
      Array.isArray(rec.evidenceIds) ? rec.evidenceIds.join("; ") : String(rec.evidenceIds ?? ""),
      Array.isArray(rec.sourceReferences) ? rec.sourceReferences.join("; ") : String(rec.sourceReferences ?? ""),
      rec.validationStep,
      Array.isArray(rec.limitations) ? rec.limitations.join("; ") : String(rec.limitations ?? ""),
    ];
  });
  return [header, ...rows].map((row) => row.map(csvCell).join(",")).join("\n");
}

/**
 * Exports an ExecutiveIntelligenceReport as safe, escaped Markdown combining core evidence
 * sections, graph summary, snapshot timelines, and separated recommendations.
 */
export function exportExecutiveMarkdown(report: ExecutiveIntelligenceReport): string {
  const rv = redactValue(report, { boundary: "report_export" });
  const target = rv.redacted ? rv.value : report;

  if (!isExportableReportObject(target)) {
    return `> Note: ${REDACTED_INTEGRITY_NOTE}\n\n${typeof target === "string" ? target : "[REDACTED:SANITIZATION_ERROR]"}`;
  }

  const sections: string[] = [];
  if (rv.redacted) {
    sections.push(`> Note: ${REDACTED_INTEGRITY_NOTE}`, "");
  }
  sections.push(
    renderIntelligenceReportMarkdown(target.coreReport),
    "",
    "## Evidence Graph & Integrity Summary",
    "",
    `- Report SHA-256: ${target.reportSha256}`,
    `- Graph SHA-256: ${target.evidenceGraph.graphSha256}`,
    `- Sources: ${target.evidenceGraph.summary.sourceCount} | Evidence nodes: ${target.evidenceGraph.summary.evidenceCount} | Duplicate edges: ${target.evidenceGraph.summary.duplicateEdgeCount} | Corroborations: ${target.evidenceGraph.summary.corroborationEdgeCount} | Conflicts: ${target.evidenceGraph.summary.conflictEdgeCount}`,
    "",
    "## Recommendations (Separated by Classification)",
    "",
  );

  if (target.recommendations.length === 0) {
    sections.push("None.");
  } else {
    for (const rec of target.recommendations) {
      sections.push(
        `- [${escapeMd(rec.priorityTier)}] [${escapeMd(rec.classification)}] (${escapeMd(rec.channel)}, confidence: ${escapeMd(rec.confidence)}) ${escapeMd(rec.title)} — ${escapeMd(rec.action)} | Validation: ${escapeMd(rec.validationStep)}`,
      );
    }
  }

  const rendered = sections.join("\n");
  if (rv.redacted) return rendered;
  const finalStr = redactString(rendered, { boundary: "report_export" });
  return finalStr.redacted ? `> Note: ${REDACTED_INTEGRITY_NOTE}\n\n${finalStr.value}` : rendered;
}
