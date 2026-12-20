import type { EvidenceFinding, Opportunity, ResearchRun } from "./types.js";
import { computeEvidenceRecordSha256, computeEvidenceSetSha256 } from "./integrity.js";
const markdownText = (value: unknown) => String(value ?? "")
  .replace(/[\r\n\t]+/g, " ")
  .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "")
  .replace(/([\\\x60*_{}\[\]()#+.!|<>])/g, "\\$1");
const CSV_FORMULA_PREFIX = /^[\s\u0000-\u001f\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]*[=+@\-|\t]/;
function csvCell(value: unknown): string {
  const raw = String(value ?? "");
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
  return [header,...findings.map(f=>[f.id,f.category,f.scope,f.sourcePlane,f.evidenceClass,f.claim,f.sourceName,f.sourceUrl??"",f.observedAt,f.confidence,f.provenance?.sourceRecordId??"",f.provenance?.sourceType??"",f.provenance?.collectedAt??"",f.provenance?.coverageStatus??"",f.provenance?.measurementDefinition??"",computeEvidenceRecordSha256(f),computeEvidenceSetSha256(findings),f.limitations.join("; ")])]
    .map(row=>row.map(csvCell).join(",")).join("\n");
}
