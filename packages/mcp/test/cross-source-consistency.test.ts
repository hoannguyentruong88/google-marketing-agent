import { describe, expect, it } from "vitest";
import {
  evaluateCrossSourceConsistency,
  type EvidenceFinding,
} from "../src/competitor-intelligence/index.js";

const baseComparison = {
  intent: "demo-request",
  market: "US",
  device: "desktop" as const,
  dateRange: { start: "2026-12-01", end: "2026-12-20" },
  measurement: "clicks",
};

const makeFinding = (overrides: Partial<EvidenceFinding> = {}): EvidenceFinding => ({
  id: "f-1",
  category: "search",
  claim: "Observed clicks",
  comparison: baseComparison,
  value: 100,
  sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
  evidenceClass: "VERIFIED",
  sourceName: "GSC",
  observedAt: "2026-12-20T08:00:00.000Z",
  scope: "customer",
  confidence: "high",
  limitations: [],
  provenance: {
    sourceRecordId: "gsc-1",
    sourceType: "gsc",
    collectedAt: "2026-12-20T08:05:00.000Z",
    coverageStatus: "complete",
    measurementDefinition: "clicks",
  },
  ...overrides,
});

describe("V1.37 cross-source consistency", () => {
  it("confirms consistency when independent sources agree within tolerance", () => {
    const gsc = makeFinding({ id: "gsc-a", value: 100 });
    const ads = makeFinding({
      id: "ads-a",
      sourceName: "Google Ads",
      value: 108,
      provenance: { sourceRecordId: "ads-1", sourceType: "google_ads", collectedAt: "2026-12-20T08:05:00.000Z", coverageStatus: "complete", measurementDefinition: "clicks" },
    });
    const report = evaluateCrossSourceConsistency([gsc, ads]);
    expect(report.overallStatus).toBe("CONSISTENT");
    expect(report.compatibleGroups).toHaveLength(1);
    expect(report.compatibleGroups[0]).toMatchObject({
      status: "CONSISTENT",
      independentSourceCount: 2,
      evidenceIds: ["ads-a", "gsc-a"],
    });
    expect(report.compatibleGroups[0].preservedFindings).toEqual([ads, gsc]);
    expect(report.compatibleGroups[0].preservedProvenance).toHaveLength(2);
  });

  it("detects numeric and categorical conflicts across independent sources", () => {
    const gsc = makeFinding({ id: "gsc-1", value: 100 });
    const ads = makeFinding({
      id: "ads-1",
      sourceName: "Google Ads",
      value: 250,
      provenance: { sourceRecordId: "ads-1", sourceType: "google_ads", collectedAt: "2026-12-20T08:05:00.000Z", coverageStatus: "complete", measurementDefinition: "clicks" },
    });
    const report = evaluateCrossSourceConsistency([gsc, ads]);
    expect(report.overallStatus).toBe("CONFLICTS_DETECTED");
    expect(report.compatibleGroups[0].status).toBe("CONFLICT");
    expect(report.compatibleGroups[0].conflictDetails[0]).toContain("diverge");
  });

  it("never combines incomparable periods, device segments, or measurement definitions", () => {
    const dec = makeFinding({ id: "dec-clicks", value: 100 });
    const nov = makeFinding({
      id: "nov-clicks",
      value: 500,
      comparison: { ...baseComparison, dateRange: { start: "2026-11-01", end: "2026-11-30" } },
      provenance: { ...dec.provenance!, sourceRecordId: "gsc-nov" },
    });
    const mobile = makeFinding({
      id: "mob-clicks",
      value: 500,
      comparison: { ...baseComparison, device: "mobile" },
      provenance: { ...dec.provenance!, sourceRecordId: "gsc-mob" },
    });
    const sessions = makeFinding({
      id: "dec-sessions",
      value: 500,
      comparison: { ...baseComparison, measurement: "sessions" },
      provenance: { sourceRecordId: "ga4-1", sourceType: "ga4", collectedAt: "2026-12-20T08:05:00.000Z", coverageStatus: "complete", measurementDefinition: "sessions" },
    });

    const report = evaluateCrossSourceConsistency([dec, nov, mobile, sessions]);
    expect(report.compatibleGroups).toHaveLength(4);
    expect(report.compatibleGroups.every(g => g.status === "SINGLE_SOURCE")).toBe(true);
    expect(report.incompatibilities.map(i => i.kind)).toEqual(
      expect.arrayContaining(["PERIOD_MISMATCH", "MEASUREMENT_DEFINITION_MISMATCH", "SEGMENT_MISMATCH"]),
    );
  });

  it("does not treat duplicated records from the same source as independent corroboration", () => {
    const first = makeFinding({ id: "copy-1", value: 100 });
    const duplicate = makeFinding({ id: "copy-2", value: 100 });
    const report = evaluateCrossSourceConsistency([first, duplicate]);
    expect(report.compatibleGroups[0]).toMatchObject({
      status: "SINGLE_SOURCE",
      independentSourceCount: 1,
      totalRecordCount: 2,
    });
    expect(report.overallStatus).toBe("INCOMPLETE");
  });

  it("excludes findings with invalid provenance or missing comparison dimensions without mutating inputs", () => {
    const invalidProv = makeFinding({
      id: "bad-prov",
      provenance: { sourceRecordId: "x", sourceType: "public_page", collectedAt: "2026-12-20T08:05:00.000Z", coverageStatus: "complete" },
    });
    const noComparison = makeFinding({ id: "no-comp", comparison: undefined });
    const report = evaluateCrossSourceConsistency([invalidProv, noComparison]);
    expect(report.excludedFindingIds).toEqual(["bad-prov", "no-comp"]);
    expect(report.incompatibilities.map(i => i.kind)).toEqual(
      expect.arrayContaining(["INVALID_PROVENANCE", "MISSING_COMPARISON_DIMENSIONS"]),
    );
  });
});
