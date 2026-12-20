import { describe, expect, it } from "vitest";
import {
  buildCompetitorIntelligenceReport,
  renderIntelligenceReportMarkdown,
  type EvidenceFinding,
} from "../src/competitor-intelligence/index.js";

const findings: EvidenceFinding[] = [
  {
    id: "cust-gsc-1",
    category: "landing-page",
    comparison: {
      intent: "demo",
      market: "US",
      device: "all",
      dateRange: { start: "2026-12-01", end: "2026-12-20" },
      measurement: "page presence",
    },
    claim: "Customer demo page receives organic impressions in GSC",
    sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
    evidenceClass: "VERIFIED",
    sourceName: "Google Search Console",
    observedAt: "2026-12-20T08:00:00.000Z",
    scope: "customer",
    confidence: "high",
    limitations: [],
    provenance: {
      sourceRecordId: "gsc-1",
      sourceType: "gsc",
      collectedAt: "2026-12-20T08:05:00.000Z",
      coverageStatus: "complete",
      measurementDefinition: "page presence",
    },
  },
  {
    id: "comp-pub-1",
    category: "landing-page",
    comparison: {
      intent: "demo",
      market: "US",
      device: "all",
      dateRange: { start: "2026-12-01", end: "2026-12-20" },
      measurement: "page presence",
    },
    claim: "Competitor publishes a dedicated demo landing page",
    sourcePlane: "PUBLIC_COMPETITOR",
    evidenceClass: "PUBLIC_OBSERVATION",
    sourceName: "Competitor Website",
    sourceUrl: "https://competitor.example/demo",
    observedAt: "2026-12-20T08:00:00.000Z",
    scope: "competitor",
    confidence: "medium",
    limitations: ["Public HTML snapshot only"],
    provenance: {
      sourceRecordId: "pub-1",
      sourceType: "public_page",
      collectedAt: "2026-12-20T08:05:00.000Z",
      coverageStatus: "complete",
      measurementDefinition: "page presence",
    },
  },
  {
    id: "inf-1",
    category: "messaging",
    claim: "Competitor appears focused on enterprise buyers based on public headline copy",
    sourcePlane: "PUBLIC_COMPETITOR",
    evidenceClass: "INFERENCE",
    sourceName: "Analyst note",
    observedAt: "2026-12-20T08:00:00.000Z",
    scope: "competitor",
    confidence: "low",
    limitations: ["Inferred from public headline wording"],
  },
];

describe("V1.40 structured competitor intelligence reporting", () => {
  it("separates verified facts, public observations, hypotheses, and unknowns with full quality telemetry", () => {
    const report = buildCompetitorIntelligenceReport({
      runId: "ci-run-40",
      generatedAt: "2026-12-20T10:00:00Z",
      competitors: [{ domain: "competitor.example" }],
      findings,
      hypotheses: [{
        id: "hyp-1",
        statement: "Adding an interactive demo preview may improve customer lead quality",
        supportingEvidenceIds: ["cust-gsc-1", "comp-pub-1"],
        validationStep: "Run an A/B landing page test on customer traffic",
        confidence: "low",
      }],
      unavailableSources: [{ source: "Ads Transparency API", reason: "Not configured" }],
    });

    expect(report.verifiedObservations.map(v => v.id)).toEqual(["cust-gsc-1"]);
    expect(report.publicObservations.map(p => p.id)).toEqual(["comp-pub-1"]);
    expect(report.hypotheses.map(h => h.id)).toEqual(["hyp-1", "inference:inf-1"]);
    expect(report.unknowns.unavailableSources).toHaveLength(1);
    expect(report.opportunities).toHaveLength(1);
    expect(report.evidenceSetSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(report.prohibitedMetricsPolicy).toContain("ROAS");

    const markdown = renderIntelligenceReportMarkdown(report);
    expect(markdown).toContain("## Verified Customer Observations");
    expect(markdown).toContain("## Public Competitor Observations");
    expect(markdown).toContain("## Hypotheses and Inferences");
    expect(markdown).toContain("## Limitations and Guardrails");
  });

  it("blocks hypotheses or public claims that fabricate competitor financial/performance metrics", () => {
    expect(() => buildCompetitorIntelligenceReport({
      runId: "bad-hyp",
      generatedAt: "2026-12-20T10:00:00Z",
      competitors: [{ domain: "competitor.example" }],
      findings: [findings[0]],
      hypotheses: [{
        id: "h-bad",
        statement: "Competitor achieves 6x ROAS on branded terms",
        supportingEvidenceIds: ["cust-gsc-1"],
        validationStep: "None",
        confidence: "low",
      }],
    })).toThrow();
  });

  it("rejects hypotheses referencing non-existent evidence IDs", () => {
    expect(() => buildCompetitorIntelligenceReport({
      runId: "bad-ref",
      generatedAt: "2026-12-20T10:00:00Z",
      competitors: [],
      findings: [findings[0]],
      hypotheses: [{
        id: "h-missing",
        statement: "Competitor emphasizes free trials",
        supportingEvidenceIds: ["does-not-exist"],
        validationStep: "Check landing page",
        confidence: "low",
      }],
    })).toThrow("unknown evidence ID");
  });
});
