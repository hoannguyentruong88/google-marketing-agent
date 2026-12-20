import type { EvidenceFinding, Opportunity, ResearchRun } from "./types.js";
const cell = (v: unknown) => String(v ?? "").replaceAll("|", "\\|").replace(/[\\r\\n]+/g, " ");
function csvCell(value: unknown): string {
  let text = String(value ?? "");
  // Spreadsheet applications may execute cells beginning with formula markers.
  // Prefix an apostrophe before CSV quoting to keep imported evidence inert.
  if (/^[\\s\\u0000-\\u001f]*[=+@-]/.test(text)) text = "'" + text;
  return '"' + text.replaceAll('"', '""') + '"';
}
export function renderMarkdownReport(run: ResearchRun, opportunities: Opportunity[] = []): string {
  const lines = [
    "# Competitor Intelligence Report", "",
    "- Run ID: " + run.id,
    "- Created: " + run.createdAt,
    "- Competitors: " + (run.competitors.map(x => x.domain).join(", ") || "None"),
    "", "## Evidence register", "",
    "| ID | Category | Scope | Evidence | Source | Observed at | Confidence |",
    "|---|---|---|---|---|---|---|"
  ];
  for (const f of run.findings) {
    lines.push("| " + cell(f.id) + " | " + cell(f.category) + " | " + cell(f.scope) + " | " + cell(f.evidenceClass) + " | " + cell(f.sourceName) + " | " + cell(f.observedAt) + " | " + cell(f.confidence) + " |");
    lines.push("  - Claim: " + f.claim);
    if (f.sourceUrl) lines.push("  - Source URL: " + f.sourceUrl);
    if (f.limitations.length) lines.push("  - Limitations: " + f.limitations.join("; "));
  }
  lines.push("", "## Opportunity matrix", "");
  if (!opportunities.length) lines.push("No cross-source opportunities established from current evidence.");
  for (const o of opportunities) {
    lines.push("### " + o.title, "- Rationale: " + o.rationale, "- Evidence IDs: " + o.evidenceIds.join(", "), "- Impact hypothesis: " + o.impactHypothesis, "- Validation: " + o.validationStep, "- Confidence: " + o.confidence, "");
  }
  lines.push("## Warnings and unavailable sources", "");
  for (const w of run.warnings) lines.push("- " + w);
  for (const u of run.unavailableSources) lines.push("- " + u.source + ": " + u.reason);
  lines.push("", "## Limitations", "", "This release does not crawl competitor websites or query an Ads Transparency Center API. Public signals do not reveal competitor spend, budget, CPA, ROAS, revenue, conversion rate or internal bidding strategy. Missing evidence is not proof of absence.");
  return lines.join("\\n");
}
export function findingsToCsv(findings: EvidenceFinding[]): string {
  const header = ["id","category","scope","sourcePlane","evidenceClass","claim","sourceName","sourceUrl","observedAt","confidence","limitations"];
  return [header,...findings.map(f=>[f.id,f.category,f.scope,f.sourcePlane,f.evidenceClass,f.claim,f.sourceName,f.sourceUrl??"",f.observedAt,f.confidence,f.limitations.join("; ")])]
    .map(row=>row.map(csvCell).join(",")).join("\\n");
}
