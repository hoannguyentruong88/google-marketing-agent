import { describe, expect, it } from "vitest";
import { AccountStore } from "../src/core/context.js";
import { registerAll } from "../src/server.js";
import { fakeServer } from "./fakes.js";
import {
  assertEvidenceProvenance,
  buildOpportunityMatrix,
  createFinding,
  createPublicPageFinding,
  isStrictIsoTimestamp,
  normalizeFindingProvenance,
  parseStrictIsoTimestamp,
  validateEvidenceProvenance,
  type EvidenceFinding,
} from "../src/competitor-intelligence/index.js";

const finding = (overrides: Partial<EvidenceFinding> = {}): EvidenceFinding => ({
  id: "ga4-1",
  category: "traffic",
  claim: "Customer analytics observation",
  sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
  evidenceClass: "VERIFIED",
  sourceName: "GA4",
  observedAt: "2026-12-20T08:00:00.000Z",
  scope: "customer",
  confidence: "high",
  limitations: [],
  provenance: {
    sourceRecordId: "record-1",
    sourceType: "ga4",
    collectedAt: "2026-12-20T08:01:00Z",
    coverageStatus: "complete",
    measurementDefinition: "sessions",
  },
  ...overrides,
});

describe("V1.34 evidence provenance integrity", () => {
  it("accepts valid provenance and normalizes stable fields", () => {
    expect(validateEvidenceProvenance(finding())).toMatchObject({
      status: "VALID",
      normalized: {
        sourceRecordId: "record-1",
        sourceType: "ga4",
        collectedAt: "2026-12-20T08:01:00.000Z",
        coverageStatus: "complete",
        measurementDefinition: "sessions",
      },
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

  describe("strict ISO 8601 timestamp validation with explicit timezones", () => {
    it.each([
      ["UTC Z", "2026-12-20T08:01:00Z", "2026-12-20T08:01:00.000Z"],
      ["fractional UTC", "2026-12-20T08:01:00.5Z", "2026-12-20T08:01:00.500Z"],
      ["positive offset", "2026-12-20T15:01:00+07:00", "2026-12-20T08:01:00.000Z"],
      ["negative offset", "2026-12-20T03:01:00-05:00", "2026-12-20T08:01:00.000Z"],
      ["leap day", "2024-02-29T23:59:59Z", "2024-02-29T23:59:59.000Z"],
    ])("accepts and normalizes %s (%s)", (_label, raw, expectedIso) => {
      const parsed = parseStrictIsoTimestamp(raw);
      expect(parsed).toMatchObject({ ok: true, iso: expectedIso });
      expect(isStrictIsoTimestamp(raw)).toBe(true);
    });

    it.each([
      ["missing timezone", "2026-12-20T08:01:00"],
      ["date only", "2026-12-20"],
      ["space separator", "2026-12-20 08:01:00Z"],
      ["non-ISO date", "Dec 20, 2026 08:01:00 GMT"],
      ["non-leap Feb 29 rollover", "2026-02-29T08:01:00Z"],
      ["impossible Feb 30 rollover", "2026-02-30T08:01:00Z"],
      ["impossible April 31", "2026-04-31T08:01:00Z"],
      ["hour 24", "2026-12-20T24:00:00Z"],
      ["minute 60", "2026-12-20T08:60:00Z"],
      ["second 60", "2026-12-20T08:01:60Z"],
      ["offset hour 24", "2026-12-20T08:01:00+24:00"],
      ["offset minute 60", "2026-12-20T08:01:00+00:60"],
      ["leading whitespace", " 2026-12-20T08:01:00Z"],
      ["trailing whitespace", "2026-12-20T08:01:00Z "],
      ["lowercase z", "2026-12-20T08:01:00z"],
    ])("rejects invalid timestamp: %s (%s)", (_label, raw) => {
      expect(parseStrictIsoTimestamp(raw)).toMatchObject({ ok: false });
      expect(validateEvidenceProvenance(finding({ provenance: { ...finding().provenance!, collectedAt: raw } }))).toMatchObject({ status: "INVALID" });
    });

    it("compares collectedAt against observedAt across timezones accurately", () => {
      const sameInstantDifferentTz = finding({
        observedAt: "2026-12-20T08:00:00Z",
        provenance: { ...finding().provenance!, collectedAt: "2026-12-20T15:00:00+07:00" },
      });
      expect(validateEvidenceProvenance(sameInstantDifferentTz)).toMatchObject({
        status: "VALID",
        normalized: { collectedAt: "2026-12-20T08:00:00.000Z" },
      });

      const earlierAcrossTz = finding({
        observedAt: "2026-12-20T08:00:00Z",
        provenance: { ...finding().provenance!, collectedAt: "2026-12-20T14:59:59+07:00" },
      });
      expect(validateEvidenceProvenance(earlierAcrossTz)).toMatchObject({
        status: "INVALID",
        reason: expect.stringContaining("collectedAt cannot be earlier than observedAt"),
      });
    });

    it("rejects invalid observedAt when validating provenance", () => {
      expect(validateEvidenceProvenance(finding({ observedAt: "2026-12-20T08:00:00" }))).toMatchObject({
        status: "INVALID",
        reason: expect.stringContaining("observation timestamp"),
      });
    });
  });

  describe("source plane, scope, source type and evidence class consistency", () => {
    it.each([
      ["google_ads", "CUSTOMER_GOOGLE_ACCOUNT", "customer", "VERIFIED"],
      ["ga4", "CUSTOMER_GOOGLE_ACCOUNT", "customer", "VERIFIED"],
      ["gsc", "CUSTOMER_GOOGLE_ACCOUNT", "customer", "INFERENCE"],
      ["gtm", "CUSTOMER_GOOGLE_ACCOUNT", "customer", "UNKNOWN"],
      ["public_page", "PUBLIC_COMPETITOR", "competitor", "PUBLIC_OBSERVATION"],
      ["third_party", "THIRD_PARTY_PROVIDER", "market", "THIRD_PARTY_ESTIMATE"],
      ["user_supplied", "USER_SUPPLIED", "market", "INFERENCE"],
    ] as const)("accepts compatible tuple (%s, %s, %s, %s)", (sourceType, sourcePlane, scope, evidenceClass) => {
      const record = finding({
        sourcePlane,
        scope,
        evidenceClass,
        provenance: { ...finding().provenance!, sourceType },
      });
      expect(validateEvidenceProvenance(record)).toMatchObject({ status: "VALID" });
    });

    it("rejects sourcePlane/scope inconsistencies", () => {
      expect(validateEvidenceProvenance(finding({ scope: "competitor" }))).toMatchObject({
        status: "INVALID",
        reason: expect.stringContaining("scope is incompatible"),
      });
      expect(validateEvidenceProvenance(finding({
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION",
        scope: "customer",
        provenance: { ...finding().provenance!, sourceType: "public_page" },
      }))).toMatchObject({ status: "INVALID", reason: expect.stringContaining("scope is incompatible") });
    });

    it("rejects incompatible evidence classes for the source plane", () => {
      expect(validateEvidenceProvenance(finding({
        sourcePlane: "PUBLIC_COMPETITOR",
        scope: "competitor",
        evidenceClass: "VERIFIED",
        provenance: { ...finding().provenance!, sourceType: "public_page" },
      }))).toMatchObject({ status: "INVALID", reason: expect.stringContaining("Evidence class is incompatible") });

      expect(validateEvidenceProvenance(finding({
        sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
        scope: "customer",
        evidenceClass: "PUBLIC_OBSERVATION",
        provenance: { ...finding().provenance!, sourceType: "ga4" },
      }))).toMatchObject({ status: "INVALID", reason: expect.stringContaining("Evidence class is incompatible") });

      expect(validateEvidenceProvenance(finding({
        sourcePlane: "THIRD_PARTY_PROVIDER",
        scope: "market",
        evidenceClass: "VERIFIED",
        provenance: { ...finding().provenance!, sourceType: "third_party" },
      }))).toMatchObject({ status: "INVALID", reason: expect.stringContaining("Evidence class is incompatible") });

      expect(validateEvidenceProvenance(finding({
        sourcePlane: "USER_SUPPLIED",
        scope: "market",
        evidenceClass: "THIRD_PARTY_ESTIMATE",
        provenance: { ...finding().provenance!, sourceType: "user_supplied" },
      }))).toMatchObject({ status: "INVALID", reason: expect.stringContaining("Evidence class is incompatible") });
    });

    it("rejects measurementDefinition conflicting with comparison.measurement", () => {
      const record = finding({
        comparison: {
          intent: "brand",
          market: "US",
          device: "all",
          dateRange: { start: "2026-12-01", end: "2026-12-20" },
          measurement: "clicks",
        },
        provenance: { ...finding().provenance!, measurementDefinition: "sessions" },
      });
      expect(validateEvidenceProvenance(record)).toMatchObject({
        status: "INVALID",
        reason: expect.stringContaining("measurementDefinition does not match comparison.measurement"),
      });
    });
  });

  describe("malformed runtime input handling", () => {
    it("fails closed on null, arrays, primitives, prototype keys and control chars", () => {
      expect(validateEvidenceProvenance(null as never)).toMatchObject({ status: "INVALID" });
      expect(validateEvidenceProvenance([] as never)).toMatchObject({ status: "INVALID" });
      expect(validateEvidenceProvenance(finding({ provenance: [] as never }))).toMatchObject({ status: "INVALID" });
      expect(validateEvidenceProvenance(finding({ provenance: { ...finding().provenance!, sourceType: "toString" as never } }))).toMatchObject({ status: "INVALID" });
      expect(validateEvidenceProvenance(finding({ provenance: { ...finding().provenance!, sourceRecordId: "rec\n1" } }))).toMatchObject({ status: "INVALID" });
      expect(validateEvidenceProvenance(finding({ provenance: { ...finding().provenance!, sourceRecordId: "a".repeat(201) } }))).toMatchObject({ status: "INVALID" });
      expect(validateEvidenceProvenance(finding({ provenance: { ...finding().provenance!, measurementDefinition: "bad\u0000def" } }))).toMatchObject({ status: "INVALID" });
    });

    it("strips unvalidated extra provenance properties and omits undefined measurementDefinition", () => {
      const withExtra = finding({
        provenance: {
          sourceRecordId: "  rec-42  ",
          sourceType: "ga4",
          collectedAt: "2026-12-20T15:01:00+07:00",
          coverageStatus: "complete",
          extraField: "should-not-leak",
        } as never,
      });
      const result = validateEvidenceProvenance(withExtra);
      expect(result.status).toBe("VALID");
      if (result.status === "VALID") {
        expect(result.normalized).toEqual({
          sourceRecordId: "rec-42",
          sourceType: "ga4",
          collectedAt: "2026-12-20T08:01:00.000Z",
          coverageStatus: "complete",
        });
        expect("measurementDefinition" in result.normalized).toBe(false);
        expect("extraField" in result.normalized).toBe(false);
      }
    });
  });

  describe("ingestion boundaries, downstream propagation and backward compatibility", () => {
    it("enforces and normalizes provenance in createFinding without mutating input", () => {
      const rawProvenance = {
        sourceRecordId: "  ga4-row-9  ",
        sourceType: "ga4" as const,
        collectedAt: "2026-12-20T15:05:00+07:00",
        coverageStatus: "complete" as const,
        measurementDefinition: "  sessions  ",
      };
      const created = createFinding({
        id: "f-1",
        category: "traffic",
        claim: "Customer GA4 sessions",
        sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
        evidenceClass: "VERIFIED",
        sourceName: "GA4",
        observedAt: new Date("2026-12-20T08:00:00.000Z"),
        scope: "customer",
        confidence: "high",
        provenance: rawProvenance,
      });
      expect(created.provenance).toEqual({
        sourceRecordId: "ga4-row-9",
        sourceType: "ga4",
        collectedAt: "2026-12-20T08:05:00.000Z",
        coverageStatus: "complete",
        measurementDefinition: "sessions",
      });
      expect(rawProvenance.sourceRecordId).toBe("  ga4-row-9  ");
    });

    it("preserves backward compatibility for legacy findings without provenance", () => {
      const legacy = finding({ provenance: undefined });
      const normalized = normalizeFindingProvenance(legacy);
      expect(normalized.provenance).toBeUndefined();
      expect(normalized).not.toBe(legacy);
    });

    it("rejects invalid public observation timestamps at createPublicPageFinding boundary", () => {
      expect(() => createPublicPageFinding({
        id: "pub-bad-ts",
        category: "landing-page",
        claim: "Observed page",
        sourceName: "Website",
        observation: {
          url: "https://competitor.example/",
          collectedAt: "2026-12-20T08:00:00",
          status: "collected",
          contentSha256: "a".repeat(64),
        },
      })).toThrow("timestamp is invalid");
    });

    it("propagates normalized UTC provenance into MCP competitor_report outputs", async () => {
      const server = fakeServer();
      registerAll(server as any, new AccountStore({ config: { accounts: {} }, credentials: { clientId: "i", clientSecret: "s", refreshToken: "r" } }));
      const report = await server.tools.competitor_report.handler({
        competitors: [],
        findings: [{
          id: "norm-1",
          category: "traffic",
          claim: "Customer GA4 sessions",
          sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
          evidenceClass: "VERIFIED",
          sourceName: "GA4",
          observedAt: "2026-12-20T15:00:00+07:00",
          scope: "customer",
          confidence: "high",
          limitations: [],
          provenance: {
            sourceRecordId: "  ga4-export-1  ",
            sourceType: "ga4",
            collectedAt: "2026-12-20T15:05:00+07:00",
            coverageStatus: "complete",
            measurementDefinition: "  sessions  ",
          },
        }],
        warnings: [],
        format: "csv",
      });
      const csv = report.content[0].text;
      expect(csv).toContain('"ga4-export-1"');
      expect(csv).toContain('"2026-12-20T08:00:00.000Z"');
      expect(csv).toContain('"2026-12-20T08:05:00.000Z"');
      expect(csv).toContain('"sessions"');
    });

    it("fails closed in buildOpportunityMatrix when a finding carries invalid provenance", () => {
      const comparison = {
        intent: "demo",
        market: "US",
        device: "all" as const,
        dateRange: { start: "2026-12-01", end: "2026-12-20" },
        measurement: "page presence",
      };
      const validCompetitor: EvidenceFinding = {
        id: "comp-1",
        category: "landing-page",
        comparison,
        claim: "Public page observed",
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION",
        sourceName: "Website",
        sourceUrl: "https://competitor.example/demo",
        observedAt: "2026-12-20T08:00:00.000Z",
        scope: "competitor",
        confidence: "low",
        limitations: [],
      };
      const invalidCustomer = finding({
        id: "cust-bad-prov",
        category: "landing-page",
        comparison,
        provenance: {
          sourceRecordId: "rec-1",
          sourceType: "ga4",
          collectedAt: "2026-12-20T08:00:00",
          coverageStatus: "complete",
          measurementDefinition: "page presence",
        },
      });
      expect(buildOpportunityMatrix([validCompetitor, invalidCustomer])).toHaveLength(0);
    });
  });
});
