import { describe, expect, it } from "vitest";
import { assertEvidenceProvenance, validateEvidenceProvenance } from "../src/competitor-intelligence/provenance-integrity.js";
import type { EvidenceFinding } from "../src/competitor-intelligence/types.js";

const finding = (overrides: Partial<EvidenceFinding> = {}): EvidenceFinding => ({
  id: "ga4-1", category: "traffic", claim: "Customer analytics observation",
  sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT", evidenceClass: "VERIFIED", sourceName: "GA4",
  observedAt: "2026-12-20T08:00:00.000Z", scope: "customer", confidence: "high", limitations: [],
  provenance: { sourceRecordId: "record-1", sourceType: "ga4", collectedAt: "2026-12-20T08:01:00Z", coverageStatus: "complete", measurementDefinition: "sessions" },
  ...overrides,
});

describe("V1.34 evidence provenance integrity", () => {
  it("accepts valid provenance and normalizes stable fields", () => {
    expect(validateEvidenceProvenance(finding())).toMatchObject({
      status: "VALID",
      normalized: { sourceRecordId: "record-1", collectedAt: "2026-12-20T08:01:00.000Z", measurementDefinition: "sessions" },
    });
  });

  it("rejects missing provenance, blank record IDs and invalid timestamps", () => {
    expect(validateEvidenceProvenance(finding({ provenance: undefined }))).toMatchObject({ status: "INVALID" });
    expect(validateEvidenceProvenance(finding({ provenance: { ...finding().provenance!, sourceRecordId: "  " } }))).toMatchObject({ status: "INVALID" });
    expect(validateEvidenceProvenance(finding({ provenance: { ...finding().provenance!, collectedAt: "not-a-date" } }))).toMatchObject({ status: "INVALID" });
  });

  it("rejects source type/source plane mismatches and invalid coverage", () => {
    expect(validateEvidenceProvenance(finding({ sourcePlane: "PUBLIC_COMPETITOR" }))).toMatchObject({ status: "INVALID" });
    expect(validateEvidenceProvenance(finding({ provenance: { ...finding().provenance!, coverageStatus: "complete-ish" as never } }))).toMatchObject({ status: "INVALID" });
  });

  it("rejects blank measurement definitions and exposes a throwing assertion", () => {
    const invalid = finding({ provenance: { ...finding().provenance!, measurementDefinition: " " } });
    expect(validateEvidenceProvenance(invalid)).toMatchObject({ status: "INVALID" });
    expect(() => assertEvidenceProvenance(invalid)).toThrow("Measurement definition");
  });
});
