import type { EvidenceFinding, Opportunity, ResearchRun } from "./types.js";
import { computeEvidenceRecordSha256, computeEvidenceSetSha256 } from "./integrity.js";
import { redactString, redactValue } from "../core/redaction.js";

const MARKER_SPLIT_RE = /(\[REDACTED:[A-Z0-9_:]+\])/g;
const EXACT_MARKER_RE = /^\[REDACTED:[A-Z0-9_:]+\]$/;

function safeRedactText(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") {
    return value ? redactString(value, { boundary: "report_export" }).value : "";
  }
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    return String(value);
  }
  const rv = redactValue(value, { boundary: "report_export" });
  if (typeof rv.value === "string") return rv.value;
  try {
    return JSON.stringify(rv.value) ?? "";
  } catch {
    return "[REDACTED:SANITIZATION_ERROR]";
  }
}

const escapeMarkdownSegment = (segment: string) =>
  segment
    .replace(/[\r\n\t]+/g, " ")
    .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "")
    .replace(/([\\\x60*_{}\[\]()#+.!|<>])/g, "\\$1");

const markdownText = (value: unknown) => {
  const redacted = safeRedactText(value);
  if (!redacted.includes("[REDACTED:")) return escapeMarkdownSegment(redacted);
  return redacted
    .split(MARKER_SPLIT_RE)
    .map((part) => (EXACT_MARKER_RE.test(part) ? part : escapeMarkdownSegment(part)))
    .join("");
};

const CSV_FORMULA_PREFIX = /^[\s\u0000-\u001f\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]*[=+@\-|\t]/;
function csvCell(value: unknown): string {
  const raw = safeRedactText(value);
  const lines = raw.split(/\r\n|\r|\n/);
  const neutralized = lines
    .map((line) => (CSV_FORMULA_PREFIX.test(line) ? "'" + line : line))
    .join("\n");
  return '"' + neutralized.replaceAll('"', '""') + '"';
}
export function renderMarkdownReport(run: ResearchRun, opportunities: Opportunity[] = []): string {
  const lines = [
    "# Competitor Intelligence Report", "",
    "- Run ID: " + markdownText(run.id),
    "- Created: " + markdownText(run.createdAt),
    "- Competitors: " + (run.competitors.map(x => markdownText(x.domain)).join(", ") || "None"),
    "- Evidence count: " + run.findings.length,
    "- Evidence set SHA-256: " + computeEvidenceSetSha256(run.findings),
    "", "## Evidence register", "",
    "| ID | Category | Scope | Evidence | Source | Observed at | Confidence | Record SHA-256 |",
    "|---|---|---|---|---|---|---|---|"
  ];
  for (const f of run.findings) {
    lines.push("| " + markdownText(f.id) + " | " + markdownText(f.category) + " | " + markdownText(f.scope) + " | " + markdownText(f.evidenceClass) + " | " + markdownText(f.sourceName) + " | " + markdownText(f.observedAt) + " | " + markdownText(f.confidence) + " | " + computeEvidenceRecordSha256(f) + " |");
    lines.push("  - Claim: " + markdownText(f.claim));
    if (f.sourceUrl) lines.push("  - Source URL: " + markdownText(f.sourceUrl));
    if (f.provenance) {
      lines.push("  - Provenance: " + markdownText(f.provenance.sourceRecordId) + " (" + markdownText(f.provenance.sourceType) + ")");
      lines.push("  - Collection: " + markdownText(f.provenance.collectedAt) + "; coverage: " + markdownText(f.provenance.coverageStatus));
      if (f.provenance.measurementDefinition) lines.push("  - Measurement definition: " + markdownText(f.provenance.measurementDefinition));
    } else {
      lines.push("  - Provenance: Not supplied");
    }
    if (f.limitations.length) lines.push("  - Limitations: " + f.limitations.map(markdownText).join("; "));
  }
  lines.push("", "## Opportunity matrix", "");
  if (!opportunities.length) lines.push("No cross-source opportunities established from current evidence.");
  for (const o of opportunities) {
    lines.push("### " + markdownText(o.title), "- Rationale: " + markdownText(o.rationale), "- Evidence IDs: " + o.evidenceIds.map(markdownText).join(", "), "- Impact hypothesis: " + markdownText(o.impactHypothesis), "- Validation: " + markdownText(o.validationStep), "- Confidence: " + markdownText(o.confidence), "");
  }
  lines.push("## Warnings and unavailable sources", "");
  for (const w of run.warnings) lines.push("- " + markdownText(w));
  for (const u of run.unavailableSources) lines.push("- " + markdownText(u.source) + ": " + markdownText(u.reason));
  lines.push("", "## Limitations", "", "Record SHA-256 values are deterministic checksums of individual evidence records. The evidence-set SHA-256 is an order-sensitive checksum over the ordered list of record checksums; it can detect record omission, insertion, reordering, or modification. They can detect changes to a record but do not authenticate the source or prove that a claim is true. This release does not crawl competitor websites or query an Ads Transparency Center API. Public signals do not reveal competitor spend, budget, CPA, ROAS, revenue, conversion rate or internal bidding strategy. Missing evidence is not proof of absence.");
  return lines.join("\n");
}
export function findingsToCsv(findings: EvidenceFinding[]): string {
  const header = ["id","category","scope","sourcePlane","evidenceClass","claim","sourceName","sourceUrl","observedAt","confidence","provenanceRecordId","provenanceSourceType","collectedAt","coverageStatus","measurementDefinition","recordSha256","evidenceSetSha256","limitations"];
  const setSha256 = computeEvidenceSetSha256(findings);
  const rows: string[][] = [
    header.map((h) => csvCell(h)),
    ...findings.map((f) => [
      csvCell(f.id),
      csvCell(f.category),
      csvCell(f.scope),
      csvCell(f.sourcePlane),
      csvCell(f.evidenceClass),
      csvCell(f.claim),
      csvCell(f.sourceName),
      csvCell(f.sourceUrl ?? ""),
      csvCell(f.observedAt),
      csvCell(f.confidence),
      csvCell(f.provenance?.sourceRecordId ?? ""),
      csvCell(f.provenance?.sourceType ?? ""),
      csvCell(f.provenance?.collectedAt ?? ""),
      csvCell(f.provenance?.coverageStatus ?? ""),
      csvCell(f.provenance?.measurementDefinition ?? ""),
      csvCell(computeEvidenceRecordSha256(f)),
      csvCell(setSha256),
      csvCell(f.limitations.map((item) => safeRedactText(item)).join("; ")),
    ]),
  ];
  return rows.map((row) => row.join(",")).join("\n");
}
