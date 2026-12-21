import { describe, expect, it } from "vitest";
import {
  scoreFindingsCoverage,
  scoreSourceCoverage,
  type EvidenceFinding,
  type SourceCoverageInput,
} from "../src/competitor-intelligence/index.js";

describe("V1.35 source coverage scoring", () => {
  it("computes complete coverage when all expected units are observed", () => {
    const inputs: SourceCoverageInput[] = [
      { sourceId: "ga4-main", sourceType: "ga4", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT", expectedUnits: 30, observedUnits: 30 },
      { sourceId: "public-lp", sourceType: "public_page", sourcePlane: "PUBLIC_COMPETITOR", expectedUnits: 5, observedUnits: 5 },
    ];
    const report = scoreSourceCoverage(inputs);
    expect(report.overallStatus).toBe("complete");
    expect(report.overallScore).toBe(1);
    expect(report.knownSourcesMeanScore).toBe(1);
    expect(report.quantifiedSourceRatio).toBe(1);
    expect(report.counts).toEqual({ total: 2, complete: 2, partial: 0, unknown: 0 });
  });

  it("quantifies partial coverage accurately and distinguishes explicit zero from missing data", () => {
    const report = scoreSourceCoverage([
      { sourceId: "pages-a", sourceType: "public_page", sourcePlane: "PUBLIC_COMPETITOR", expectedUnits: 4, observedUnits: 3 },
      { sourceId: "pages-b", sourceType: "public_page", sourcePlane: "PUBLIC_COMPETITOR", expectedUnits: 4, observedUnits: 0 },
    ]);
    expect(report.overallStatus).toBe("partial");
    expect(report.overallScore).toBe(0.375);
    expect(report.entries.find(e => e.sourceId === "pages-a")?.score).toBe(0.75);
    expect(report.entries.find(e => e.sourceId === "pages-b")?.score).toBe(0);
    expect(report.limitations.some(l => l.includes("absence of observations"))).toBe(true);
  });

  it("never interprets missing or unknown coverage as zero", () => {
    const report = scoreSourceCoverage([
      { sourceId: "known-1", sourceType: "ga4", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT", expectedUnits: 10, observedUnits: 10 },
      { sourceId: "missing-obs", sourceType: "public_page", sourcePlane: "PUBLIC_COMPETITOR", expectedUnits: 10, observedUnits: null },
      { sourceId: "unknown-only", sourceType: "third_party", sourcePlane: "THIRD_PARTY_PROVIDER", coverageStatus: "unknown" },
    ]);
    expect(report.overallStatus).toBe("partial");
    expect(report.overallScore).toBeNull();
    expect(report.knownSourcesMeanScore).toBe(1);
    expect(report.quantifiedSourceRatio).toBe(0.3333);
    expect(report.entries.find(e => e.sourceId === "missing-obs")).toMatchObject({ status: "unknown", score: null });
    expect(report.entries.find(e => e.sourceId === "unknown-only")).toMatchObject({ status: "unknown", score: null });
    expect(report.limitations.some(l => l.includes("not interpreted as zero") || l.includes("rather than zero"))).toBe(true);
  });

  it("returns unknown status and null score for an empty source list", () => {
    const report = scoreSourceCoverage([]);
    expect(report.overallStatus).toBe("unknown");
    expect(report.overallScore).toBeNull();
    expect(report.knownSourcesMeanScore).toBeNull();
    expect(report.quantifiedSourceRatio).toBe(0);
  });

  it("produces deterministic ordering regardless of input order", () => {
    const a: SourceCoverageInput = { sourceId: "src-a", sourceType: "gsc", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT", expectedUnits: 10, observedUnits: 8 };
    const b: SourceCoverageInput = { sourceId: "src-b", sourceType: "public_page", sourcePlane: "PUBLIC_COMPETITOR", expectedUnits: 5, observedUnits: 5 };
    expect(scoreSourceCoverage([b, a])).toEqual(scoreSourceCoverage([a, b]));
  });

  it("rejects malformed coverage inputs and duplicate sourceIds", () => {
    expect(() => scoreSourceCoverage([{ sourceId: " ", sourceType: "ga4", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT" }])).toThrow("sourceId");
    expect(() => scoreSourceCoverage([{ sourceId: "x", sourceType: "ga4", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT", expectedUnits: 0, observedUnits: 0 }])).toThrow("positive");
    expect(() => scoreSourceCoverage([{ sourceId: "x", sourceType: "ga4", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT", expectedUnits: 5, observedUnits: 6 }])).toThrow("cannot exceed");
    expect(() => scoreSourceCoverage([{ sourceId: "x", sourceType: "ga4", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT", expectedUnits: 5, observedUnits: -1 }])).toThrow("non-negative");
    expect(() => scoreSourceCoverage([
      { sourceId: "dup", sourceType: "ga4", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT", coverageStatus: "complete" },
      { sourceId: "dup", sourceType: "ga4", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT", coverageStatus: "complete" },
    ])).toThrow("Duplicate sourceId");
  });

  it("derives coverage directly from EvidenceFinding records including legacy records without provenance", () => {
    const findings: EvidenceFinding[] = [
      {
        id: "f-complete",
        category: "traffic",
        claim: "Customer GA4 sessions",
        sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
        evidenceClass: "VERIFIED",
        sourceName: "GA4",
        observedAt: "2026-12-20T08:00:00.000Z",
        scope: "customer",
        confidence: "high",
        limitations: [],
        provenance: { sourceRecordId: "r1", sourceType: "ga4", collectedAt: "2026-12-20T08:05:00.000Z", coverageStatus: "complete" },
      },
      {
        id: "f-legacy",
        category: "landing-page",
        claim: "Observed public landing page",
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION",
        sourceName: "Website",
        observedAt: "2026-12-20T08:00:00.000Z",
        scope: "competitor",
        confidence: "low",
        limitations: ["Snapshot"],
      },
    ];
    const report = scoreFindingsCoverage(findings);
    expect(report.overallStatus).toBe("partial");
    expect(report.overallScore).toBeNull();
    expect(report.counts).toEqual({ total: 2, complete: 1, partial: 0, unknown: 1 });
  });
});
