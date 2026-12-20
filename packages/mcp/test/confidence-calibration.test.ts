import { describe, expect, it } from "vitest";
import {
  calibrateEvidenceConfidence,
  type EvidenceFinding,
} from "../src/competitor-intelligence/index.js";

const REF_TIME = "2026-12-20T12:00:00.000Z";

const verifiedFinding = (overrides: Partial<EvidenceFinding> = {}): EvidenceFinding => ({
  id: "v-1",
  category: "traffic",
  claim: "Customer GA4 sessions",
  sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
  evidenceClass: "VERIFIED",
  sourceName: "GA4",
  observedAt: "2026-12-20T10:00:00.000Z",
  scope: "customer",
  confidence: "high",
  limitations: [],
  provenance: {
    sourceRecordId: "ga4-rec-1",
    sourceType: "ga4",
    collectedAt: "2026-12-20T10:05:00.000Z",
    coverageStatus: "complete",
  },
  ...overrides,
});

const publicFinding = (overrides: Partial<EvidenceFinding> = {}): EvidenceFinding => ({
  id: "p-1",
  category: "landing-page",
  claim: "Public pricing page observed",
  sourcePlane: "PUBLIC_COMPETITOR",
  evidenceClass: "PUBLIC_OBSERVATION",
  sourceName: "Competitor site",
  sourceUrl: "https://competitor.example/pricing",
  observedAt: "2026-12-20T10:00:00.000Z",
  scope: "competitor",
  confidence: "high",
  limitations: [],
  provenance: {
    sourceRecordId: "pub-1",
    sourceType: "public_page",
    collectedAt: "2026-12-20T10:05:00.000Z",
    coverageStatus: "complete",
  },
  ...overrides,
});

describe("V1.38 confidence calibration", () => {
  it("grants high confidence for fresh, complete, valid-provenance verified customer evidence", () => {
    const result = calibrateEvidenceConfidence([verifiedFinding()], { referenceTime: REF_TIME });
    expect(result.calibratedConfidence).toBe("high");
    expect(result.independentSourceCount).toBe(1);
    expect(result.duplicateRecordCount).toBe(0);
    expect(result.factors).toHaveLength(6);
  });

  it("never upgrades confidence solely because duplicate copies of the same source exist", () => {
    const one = publicFinding({ id: "p-copy-1", confidence: "medium" });
    const two = publicFinding({ id: "p-copy-2", confidence: "medium" });
    const three = publicFinding({ id: "p-copy-3", confidence: "high" });

    const single = calibrateEvidenceConfidence([one], { referenceTime: REF_TIME });
    const duplicated = calibrateEvidenceConfidence([one, two, three], { referenceTime: REF_TIME });

    expect(duplicated.independentSourceCount).toBe(1);
    expect(duplicated.duplicateRecordCount).toBe(2);
    expect(duplicated.calibratedConfidence).toBe(single.calibratedConfidence);
    expect(duplicated.score).toBe(single.score);
  });

  it("caps confidence conservatively for stale, aging, partial, unknown, missing provenance, and conflict", () => {
    const aging = calibrateEvidenceConfidence(
      [verifiedFinding({ observedAt: "2026-12-18T10:00:00.000Z" })],
      { referenceTime: REF_TIME },
    );
    expect(aging.calibratedConfidence).toBe("medium");

    const stale = calibrateEvidenceConfidence(
      [verifiedFinding({ observedAt: "2026-12-01T10:00:00.000Z" })],
      { referenceTime: REF_TIME },
    );
    expect(stale.calibratedConfidence).toBe("low");

    const partialCoverage = calibrateEvidenceConfidence(
      [verifiedFinding({ provenance: { ...verifiedFinding().provenance!, coverageStatus: "partial" } })],
      { referenceTime: REF_TIME },
    );
    expect(partialCoverage.calibratedConfidence).toBe("medium");

    const unknownCoverage = calibrateEvidenceConfidence(
      [verifiedFinding({ provenance: { ...verifiedFinding().provenance!, coverageStatus: "unknown" } })],
      { referenceTime: REF_TIME },
    );
    expect(unknownCoverage.calibratedConfidence).toBe("low");

    const noProvenance = calibrateEvidenceConfidence(
      [verifiedFinding({ provenance: undefined })],
      { referenceTime: REF_TIME },
    );
    expect(noProvenance.calibratedConfidence).toBe("low");

    const conflict = calibrateEvidenceConfidence(
      [verifiedFinding()],
      { referenceTime: REF_TIME, hasCrossSourceConflict: true },
    );
    expect(conflict.calibratedConfidence).toBe("low");
  });

  it("caps public competitor observations at medium and third-party estimates at low", () => {
    const pubA = publicFinding({ id: "p1", provenance: { ...publicFinding().provenance!, sourceRecordId: "pub-a" } });
    const pubB = publicFinding({ id: "p2", sourceUrl: "https://competitor.example/about", provenance: { ...publicFinding().provenance!, sourceRecordId: "pub-b" } });
    const calibratedPublic = calibrateEvidenceConfidence([pubA, pubB], { referenceTime: REF_TIME });
    expect(calibratedPublic.calibratedConfidence).toBe("medium");
    expect(calibratedPublic.independentSourceCount).toBe(2);

    const thirdParty: EvidenceFinding = {
      id: "tp-1",
      category: "keyword",
      claim: "Third-party volume estimate",
      sourcePlane: "THIRD_PARTY_PROVIDER",
      evidenceClass: "THIRD_PARTY_ESTIMATE",
      sourceName: "Provider X",
      observedAt: "2026-12-20T10:00:00.000Z",
      scope: "market",
      confidence: "high",
      limitations: ["Estimated"],
      provenance: { sourceRecordId: "tp-1", sourceType: "third_party", collectedAt: "2026-12-20T10:05:00.000Z", coverageStatus: "complete" },
    };
    expect(calibrateEvidenceConfidence([thirdParty], { referenceTime: REF_TIME }).calibratedConfidence).toBe("low");
  });
});
