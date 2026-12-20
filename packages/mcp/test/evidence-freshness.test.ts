import { describe, expect, it } from "vitest";
import {
  assessEvidenceFreshness,
  DEFAULT_FRESHNESS_POLICIES,
  resolveFreshnessPolicies,
  summarizeEvidenceFreshness,
  type EvidenceFinding,
} from "../src/competitor-intelligence/index.js";

const makeFinding = (overrides: Partial<EvidenceFinding> = {}): EvidenceFinding => ({
  id: "f-1",
  category: "traffic",
  claim: "GA4 sessions observed",
  sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
  evidenceClass: "VERIFIED",
  sourceName: "GA4",
  observedAt: "2026-12-20T00:00:00.000Z",
  scope: "customer",
  confidence: "high",
  limitations: [],
  provenance: {
    sourceRecordId: "ga4-1",
    sourceType: "ga4",
    collectedAt: "2026-12-20T00:05:00.000Z",
    coverageStatus: "complete",
  },
  ...overrides,
});

describe("V1.36 evidence freshness", () => {
  it("classifies fresh, aging, and stale at exact boundary conditions", () => {
    const base = makeFinding({ observedAt: "2026-12-20T00:00:00.000Z" });
    expect(assessEvidenceFreshness(base, "2026-12-21T00:00:00.000Z")).toMatchObject({ status: "fresh", ageHours: 24 });
    expect(assessEvidenceFreshness(base, "2026-12-21T00:00:00.001Z")).toMatchObject({ status: "aging" });
    expect(assessEvidenceFreshness(base, "2026-12-23T00:00:00.000Z")).toMatchObject({ status: "aging", ageHours: 72 });
    expect(assessEvidenceFreshness(base, "2026-12-23T00:00:00.001Z")).toMatchObject({ status: "stale" });
  });

  it("evaluates freshness by observedAt and never assumes collection time equals observation time", () => {
    const oldObservationRecentCollection = makeFinding({
      observedAt: "2026-12-10T00:00:00.000Z",
      provenance: {
        sourceRecordId: "ga4-old",
        sourceType: "ga4",
        collectedAt: "2026-12-20T11:55:00.000Z",
        coverageStatus: "complete",
      },
    });
    const assessment = assessEvidenceFreshness(oldObservationRecentCollection, "2026-12-20T12:00:00.000Z");
    expect(assessment.status).toBe("stale");
    expect(assessment.ageHours).toBe(252);
    expect(assessment.collectionLagHours).toBeCloseTo(251.9167, 3);
    expect(assessment.limitations.some(l => l.includes("Collection lag"))).toBe(true);
  });

  it("handles timezone offsets accurately across observedAt and referenceTime", () => {
    const tzFinding = makeFinding({ observedAt: "2026-12-20T07:00:00+07:00" });
    const exactBoundary = assessEvidenceFreshness(tzFinding, "2026-12-20T19:00:00-05:00");
    expect(exactBoundary).toMatchObject({ status: "fresh", ageHours: 24 });

    const oneSecondPast = assessEvidenceFreshness(tzFinding, "2026-12-20T19:00:01-05:00");
    expect(oneSecondPast.status).toBe("aging");
  });

  it("marks invalid, missing-timezone, and future observation timestamps as unknown", () => {
    const noTz = makeFinding({ observedAt: "2026-12-20T00:00:00" });
    expect(assessEvidenceFreshness(noTz, "2026-12-20T01:00:00Z")).toMatchObject({ status: "unknown", ageHours: null });

    const future = makeFinding({ observedAt: "2026-12-21T00:00:00Z" });
    expect(assessEvidenceFreshness(future, "2026-12-20T01:00:00Z")).toMatchObject({ status: "unknown", ageHours: null });
  });

  it("supports configurable freshness policies per source type and validates overrides", () => {
    const custom = resolveFreshnessPolicies({ public_page: { freshWithinHours: 6, agingWithinHours: 12 } });
    expect(custom.public_page).toEqual({ freshWithinHours: 6, agingWithinHours: 12 });
    expect(custom.gsc).toEqual(DEFAULT_FRESHNESS_POLICIES.gsc);

    const publicFinding = makeFinding({
      id: "pub-1",
      sourcePlane: "PUBLIC_COMPETITOR",
      evidenceClass: "PUBLIC_OBSERVATION",
      scope: "competitor",
      observedAt: "2026-12-20T00:00:00Z",
      provenance: { sourceRecordId: "p1", sourceType: "public_page", collectedAt: "2026-12-20T00:00:00Z", coverageStatus: "complete" },
    });
    expect(assessEvidenceFreshness(publicFinding, "2026-12-20T08:00:00Z", { public_page: { freshWithinHours: 6, agingWithinHours: 12 } }).status).toBe("aging");
    expect(() => resolveFreshnessPolicies({ ga4: { freshWithinHours: 24, agingWithinHours: 12 } })).toThrow("agingWithinHours");
    expect(() => resolveFreshnessPolicies({ ga4: { freshWithinHours: 0, agingWithinHours: 12 } })).toThrow("freshWithinHours");
  });

  it("summarizes freshness conservatively across mixed findings and rejects bad referenceTime", () => {
    const freshFinding = makeFinding({ id: "a", observedAt: "2026-12-20T10:00:00Z" });
    const agingFinding = makeFinding({ id: "b", observedAt: "2026-12-18T10:00:00Z" });
    const staleFinding = makeFinding({ id: "c", observedAt: "2026-12-10T10:00:00Z" });
    const summary = summarizeEvidenceFreshness([staleFinding, freshFinding, agingFinding], "2026-12-20T12:00:00Z");
    expect(summary.overallStatus).toBe("stale");
    expect(summary.counts).toEqual({ total: 3, fresh: 1, aging: 1, stale: 1, unknown: 0 });
    expect(summary.assessments.map(a => a.findingId)).toEqual(["a", "b", "c"]);
    expect(() => summarizeEvidenceFreshness([], "2026-12-20")).toThrow("referenceTime");
  });
});
