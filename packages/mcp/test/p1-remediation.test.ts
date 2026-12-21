import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  analyzeGa4MeasurementGaps,
  analyzeLandingPageStructure,
  buildCompetitorSnapshotHistory,
  buildDashboardContract,
  buildEvidenceGraph,
  buildExecutiveIntelligenceReport,
  buildOpportunityMatrix,
  buildRecommendationPackage,
  calibrateEvidenceConfidence,
  canonicalizeJson,
  createSignedEvidenceManifest,
  createSignedKeyLifecycleManifest,
  createSignedKeyRegistrySnapshot,
  createSnapshotHistoryCheckpoint,
  detectCompetitorPageChanges,
  evaluateCrossSourceConsistency,
  exportExecutiveMarkdown,
  exportRecommendationsToCsv,
  findingsToCsv,
  generateExplainableRecommendations,
  renderMarkdownReport,
  validateDashboardContract,
  validateKeyLifecycleHistory,
  validatePublicSourceCollectionRequest,
  verifyCompetitorSnapshotHistory,
  verifySignedEvidenceManifest,
  verifySignedEvidenceManifestWithRegistry,
  verifySignedKeyLifecycleManifest,
  verifySignedKeyLifecycleManifestWithRegistry,
  type CompetitorSnapshotHistory,
  type EvidenceFinding,
  type ExplainableRecommendation,
  type ResearchRun,
} from "../src/competitor-intelligence/index.js";
import { registerCompetitorIntelligenceTools } from "../src/competitor-intelligence/tools.js";
import type { Tool } from "../src/core/tool.js";

describe("V1.60 Phase P1 Remediation Regression Suite (F-04, F-05, F-07, F-08, F-09, F-10)", () => {
  describe("F-04: Change detection completeness and HTML size bounds", () => {
    it("detects <input type='submit'> CTA value changes as MEANINGFUL_CHANGE", () => {
      const before = {
        snapshotId: "s1",
        url: "https://rival.example/demo",
        observedAt: "2026-12-20T08:00:00Z",
        html: `<html><head><title>Demo</title></head><body><h1>Platform</h1><form><input type="submit" value="Start Free Trial"/></form></body></html>`,
      };
      const after = {
        snapshotId: "s2",
        url: "https://rival.example/demo",
        observedAt: "2026-12-20T09:00:00Z",
        html: `<html><head><title>Demo</title></head><body><h1>Platform</h1><form><input type="submit" value="Contact Sales"/></form></body></html>`,
      };
      const report = detectCompetitorPageChanges(before, after);
      expect(report.status).toBe("MEANINGFUL_CHANGE");
      expect(report.changes.map((c) => c.field)).toContain("ctaTexts");
    });

    it("detects CTA href destination changes while ignoring pure UTM tracking param changes", () => {
      const base = {
        snapshotId: "s1",
        url: "https://rival.example/pricing",
        observedAt: "2026-12-20T08:00:00Z",
        html: `<html><body><h1>Pricing</h1><a class="cta" href="https://rival.example/signup?utm_source=a">Get Started</a></body></html>`,
      };
      const trackingOnly = {
        snapshotId: "s2",
        url: "https://rival.example/pricing",
        observedAt: "2026-12-20T09:00:00Z",
        html: `<html><body><h1>Pricing</h1><a class="cta" href="https://rival.example/signup?utm_source=b&gclid=123">Get Started</a></body></html>`,
      };
      const destChanged = {
        snapshotId: "s3",
        url: "https://rival.example/pricing",
        observedAt: "2026-12-20T10:00:00Z",
        html: `<html><body><h1>Pricing</h1><a class="cta" href="https://rival.example/enterprise-demo">Get Started</a></body></html>`,
      };
      expect(detectCompetitorPageChanges(base, trackingOnly).status).toBe("NOISE_ONLY");
      const changed = detectCompetitorPageChanges(base, destChanged);
      expect(changed.status).toBe("MEANINGFUL_CHANGE");
      expect(changed.changes.map((c) => c.field)).toContain("ctaTargets");
    });

    it("detects <img alt> and JSON-LD price changes as MEANINGFUL_CHANGE", () => {
      const before = {
        snapshotId: "s1",
        url: "https://rival.example/product",
        observedAt: "2026-12-20T08:00:00Z",
        html: `<html><head><script type="application/ld+json">{"@type":"Product","offers":{"price":"49","priceCurrency":"USD"}}</script></head><body><img src="/a.png" alt="Starter plan dashboard"/></body></html>`,
      };
      const altChanged = {
        snapshotId: "s2",
        url: "https://rival.example/product",
        observedAt: "2026-12-20T09:00:00Z",
        html: `<html><head><script type="application/ld+json">{"@type":"Product","offers":{"price":"49","priceCurrency":"USD"}}</script></head><body><img src="/a.png" alt="Enterprise AI workflow dashboard"/></body></html>`,
      };
      const priceChanged = {
        snapshotId: "s3",
        url: "https://rival.example/product",
        observedAt: "2026-12-20T10:00:00Z",
        html: `<html><head><script type="application/ld+json">{"offers":{"priceCurrency":"USD","price":"99"},"@type":"Product"}</script></head><body><img src="/a.png" alt="Starter plan dashboard"/></body></html>`,
      };
      expect(detectCompetitorPageChanges(before, altChanged).changes.map((c) => c.field)).toContain("imageAlts");
      expect(detectCompetitorPageChanges(before, priceChanged).changes.map((c) => c.field)).toContain("structuredDataJsonLd");
    });

    it("rejects oversized HTML documents exceeding 1 MiB byte bound", () => {
      const hugeHtml = `<html><body>${"a".repeat(1024 * 1024 + 32)}</body></html>`;
      expect(() =>
        detectCompetitorPageChanges(
          { snapshotId: "s1", url: "https://rival.example/", observedAt: "2026-12-20T08:00:00Z", html: hugeHtml },
          { snapshotId: "s2", url: "https://rival.example/", observedAt: "2026-12-20T09:00:00Z", html: "<html></html>" },
        ),
      ).toThrow(/maximum permitted byte limit/i);
    });
  });

  describe("F-05: VERIFIED_ACTION requires traceable VERIFIED customer evidence and calibrated confidence", () => {
    it("downgrades unlinked GA4 recommendations to HYPOTHESIS_EXPERIMENT with low confidence", () => {
      const custLp = analyzeLandingPageStructure({
        snapshotId: "c1",
        url: "https://customer.example/demo",
        observedAt: "2026-12-20T08:00:00Z",
        html: `<html><body><h1>Demo</h1><form><input type="email"/><button>Book a demo</button></form></body></html>`,
      });
      const ga4Gaps = analyzeGa4MeasurementGaps({
        customerGa4: { propertyId: "properties/1", keyEvents: [], linkedGoogleAds: false },
        customerLandingPage: custLp,
      });

      const recs = generateExplainableRecommendations({ ga4GapReports: [ga4Gaps] });
      expect(recs.length).toBeGreaterThan(0);
      for (const rec of recs) {
        expect(rec.classification).toBe("HYPOTHESIS_EXPERIMENT");
        expect(rec.confidence).toBe("low");
        expect(rec.limitations.some((l) => /downgraded to HYPOTHESIS_EXPERIMENT/i.test(l))).toBe(true);
      }
    });

    it("fails closed in buildRecommendationPackage when a VERIFIED_ACTION lacks a resolved VERIFIED customer finding", () => {
      const forgedRec: ExplainableRecommendation = {
        id: "ga4:properties/1:MISSING_LEAD_KEY_EVENT",
        channel: "ga4",
        priorityTier: "P1",
        classification: "VERIFIED_ACTION",
        title: "Forged unlinked verified action",
        action: "Configure lead key event",
        rationale: "No linked evidence",
        evidenceIds: [],
        sourceReferences: ["ga4:properties/1"],
        confidence: "high",
        validationStep: "Check DebugView",
        limitations: [],
      };
      expect(() =>
        buildRecommendationPackage([forgedRec], [], { failOnUnresolvedEvidence: true }),
      ).toThrow(/VERIFIED_ACTION recommendation .* must link to at least one resolved VERIFIED customer finding/i);

      const nonStrict = buildRecommendationPackage([forgedRec], [], { failOnUnresolvedEvidence: false });
      expect(nonStrict.unbackedVerifiedActionCount).toBe(1);
    });
  });

  describe("F-07: Historical snapshot chain verification, tamper detection, and rollback checkpoints", () => {
    const snapshots = [
      {
        snapshotId: "snap-1",
        url: "https://rival.example/pricing",
        observedAt: "2026-12-18T10:00:00Z",
        html: "<html><head><title>Pricing</title></head><body><h1>$49/mo</h1></body></html>",
      },
      {
        snapshotId: "snap-2",
        url: "https://rival.example/pricing",
        observedAt: "2026-12-19T10:00:00Z",
        html: "<html><head><title>Pricing</title></head><body><h1>$79/mo</h1></body></html>",
      },
    ];

    it("verifies an untampered snapshot history and matching rollback checkpoint", () => {
      const history = buildCompetitorSnapshotHistory(snapshots);
      const verified = verifyCompetitorSnapshotHistory(history);
      expect(verified).toEqual({
        status: "VERIFIED",
        normalizedUrl: "https://rival.example/pricing",
        sequence: 2,
        historySha256: history.historySha256,
      });
      const checkpoint = createSnapshotHistoryCheckpoint(verified);
      expect(verifyCompetitorSnapshotHistory(history, checkpoint)).toEqual(verified);
    });

    it("detects entry modification, deletion/truncation, reordering, and checkpoint rollback", () => {
      const history = buildCompetitorSnapshotHistory(snapshots);
      const checkpoint = createSnapshotHistoryCheckpoint(verifyCompetitorSnapshotHistory(history));

      const tamperedEntry: CompetitorSnapshotHistory = {
        ...history,
        entries: [
          history.entries[0],
          { ...history.entries[1], observedAt: "2026-12-19T11:00:00.000Z" },
        ],
      };
      expect(verifyCompetitorSnapshotHistory(tamperedEntry).status).toBe("TAMPERED");

      const reordered: CompetitorSnapshotHistory = {
        ...history,
        entries: [history.entries[1], history.entries[0]],
      };
      expect(verifyCompetitorSnapshotHistory(reordered).status).toBe("TAMPERED");

      const rolledBack = buildCompetitorSnapshotHistory([snapshots[0]]);
      const rollbackCheck = verifyCompetitorSnapshotHistory(rolledBack, checkpoint);
      expect(rollbackCheck.status).toBe("ROLLBACK_DETECTED");
    });
  });

  describe("F-08: Repeated scrapes of same canonical public URL cannot inflate independent source counts", () => {
    it("treats repeated scrapes of the same public URL (even with distinct sourceRecordId & UTM params) as 1 independent source", () => {
      const baseComparison = {
        intent: "enterprise crm",
        market: "US",
        device: "desktop" as const,
        dateRange: { start: "2026-12-01", end: "2026-12-20" },
        measurement: "page_cta",
      };
      const scrape1: EvidenceFinding = {
        id: "scrape-1",
        category: "landing-page",
        comparison: baseComparison,
        claim: "Rival page shows Book a Demo CTA",
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION",
        sourceName: "Rival Public Page",
        sourceUrl: "https://rival.example/demo?utm_source=run1",
        observedAt: "2026-12-20T08:00:00Z",
        scope: "competitor",
        confidence: "medium",
        limitations: [],
        provenance: {
          sourceRecordId: "run-1-record",
          sourceType: "public_page",
          collectedAt: "2026-12-20T08:01:00Z",
          coverageStatus: "complete",
          measurementDefinition: "page_cta",
        },
      };
      const scrape2: EvidenceFinding = {
        ...scrape1,
        id: "scrape-2",
        sourceUrl: "https://rival.example/demo?utm_source=run2&gclid=xyz",
        observedAt: "2026-12-20T09:00:00Z",
        provenance: {
          ...scrape1.provenance!,
          sourceRecordId: "run-2-record",
          collectedAt: "2026-12-20T09:01:00Z",
        },
      };

      const calibrated = calibrateEvidenceConfidence([scrape1, scrape2], {
        referenceTime: "2026-12-20T10:00:00Z",
      });
      expect(calibrated.independentSourceCount).toBe(1);
      expect(calibrated.duplicateRecordCount).toBe(1);

      const opps = buildOpportunityMatrix([scrape1, scrape2]);
      expect(opps).toHaveLength(0);
    });
  });

  describe("F-09: Intra-source conflict detection and strict ISO timestamp validation", () => {
    it("detects conflicting scalar values emitted by the same canonical source (even alongside another source)", () => {
      const comparison = {
        intent: "pricing",
        market: "US",
        device: "desktop" as const,
        dateRange: { start: "2026-12-01", end: "2026-12-20" },
        measurement: "tier_price",
      };
      const f1: EvidenceFinding = {
        id: "p1",
        category: "pricing",
        comparison,
        claim: "Starter tier listed at $49/month",
        value: 49,
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION",
        sourceName: "Rival Pricing Page",
        sourceUrl: "https://rival.example/pricing",
        observedAt: "2026-12-20T08:00:00Z",
        scope: "competitor",
        confidence: "medium",
        limitations: [],
        provenance: {
          sourceRecordId: "rec-1",
          sourceType: "public_page",
          collectedAt: "2026-12-20T08:01:00Z",
          coverageStatus: "complete",
          measurementDefinition: "tier_price",
        },
      };
      const f2: EvidenceFinding = {
        ...f1,
        id: "p2",
        claim: "Starter tier listed at $99/month",
        value: 99,
        provenance: {
          ...f1.provenance!,
          sourceRecordId: "rec-2",
        },
      };

      const report = evaluateCrossSourceConsistency([f1, f2]);
      expect(report.overallStatus).toBe("CONFLICTS_DETECTED");
      expect(report.compatibleGroups[0].status).toBe("CONFLICT");
      expect(report.compatibleGroups[0].conflictDetails.some((d) => /Intra-source records/i.test(d))).toBe(true);
    });

    it("rejects non-ISO/timezone-less timestamps in key registry, lifecycle, and source collection", () => {
      const { publicKey, privateKey } = generateKeyPairSync("ed25519");
      const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
      const privPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
      const evManifest = createSignedEvidenceManifest([], "k1", privPem);
      const lcManifest = createSignedKeyLifecycleManifest([], "k1", privPem);

      const regRes = verifySignedEvidenceManifestWithRegistry(
        [],
        evManifest,
        [{ keyId: "k1", algorithm: "Ed25519", publicKeyPem: pubPem, status: "ACTIVE", validFrom: "2026-01-01", validUntil: "2027-01-01T00:00:00Z" }],
        "2026-12-20T00:00:00Z",
      );
      expect(regRes).toEqual({ status: "INVALID_INPUT", reason: "Trusted key validity window is invalid" });

      const lcRegRes = verifySignedKeyLifecycleManifestWithRegistry(
        [],
        lcManifest,
        [{ keyId: "k1", algorithm: "Ed25519", publicKeyPem: pubPem, status: "ACTIVE", validFrom: "2026-01-01T00:00:00Z", validUntil: "2027-01-01T00:00:00Z" }],
        "Dec 20, 2026",
      );
      expect(lcRegRes).toEqual({ status: "INVALID_INPUT", reason: "Trusted registry or verification time is invalid" });

      const histRes = validateKeyLifecycleHistory([
        { eventId: "e1", keyId: "k1", action: "REGISTERED", occurredAt: "2026-02-30T00:00:00Z" },
      ]);
      expect(histRes).toMatchObject({ status: "INVALID_HISTORY", eventId: "e1" });

      const reqRes = validatePublicSourceCollectionRequest({
        requestId: "r1",
        competitorDomain: "rival.example",
        urls: ["https://rival.example/"],
        requestedAt: "2026-12-20 10:00:00",
        purpose: "public_metadata",
      });
      expect(reqRes.status).toBe("INVALID");
    });

    it("normalizes non-provenance observedAt timestamps to canonical UTC in competitor_report MCP tool", async () => {
      const handlers = new Map<string, (args: Record<string, unknown>) => Promise<{ content: Array<{ text: string }> }>>();
      const mockTool = ((name: string, _desc: string, _schema: unknown, handler: (args: Record<string, unknown>) => Promise<{ content: Array<{ text: string }> }>) => {
        handlers.set(name, handler);
      }) as unknown as Tool;
      registerCompetitorIntelligenceTools(mockTool);

      const handler = handlers.get("competitor_report")!;
      const res = await handler({
        competitors: [{ domain: "rival.example" }],
        findings: [
          {
            id: "f-tz",
            category: "landing-page",
            claim: "Public heading observed",
            sourcePlane: "PUBLIC_COMPETITOR",
            evidenceClass: "PUBLIC_OBSERVATION",
            sourceName: "Rival",
            observedAt: "2026-12-20T10:00:00+02:00",
            scope: "competitor",
            confidence: "medium",
            limitations: [],
          },
        ],
        warnings: [],
        format: "csv",
      });
      expect(res.content[0].text).toContain("2026-12-20T08:00:00.000Z");
      expect(res.content[0].text).not.toContain("+02:00");
    });
  });

  describe("F-10: Cryptographic canonicalization, keyId/keyType hardening, export sanitization, and dashboard contract validation", () => {
    it("rejects newline-injected keyId and non-Ed25519 keys in signing and verification APIs", () => {
      const { privateKey: edPriv } = generateKeyPairSync("ed25519");
      const edPrivPem = edPriv.export({ type: "pkcs8", format: "pem" }).toString();
      const { publicKey: rsaPub, privateKey: rsaPriv } = generateKeyPairSync("rsa", { modulusLength: 2048 });
      const rsaPubPem = rsaPub.export({ type: "spki", format: "pem" }).toString();
      const rsaPrivPem = rsaPriv.export({ type: "pkcs8", format: "pem" }).toString();

      expect(() => createSignedEvidenceManifest([], "bad\nkey", edPrivPem)).toThrow(/control or delimiter/i);
      expect(() => createSignedEvidenceManifest([], "k-rsa", rsaPrivPem)).toThrow(/Ed25519/i);

      const validManifest = createSignedEvidenceManifest([], "k-ed", edPrivPem);
      expect(verifySignedEvidenceManifest([], validManifest, "k-ed", rsaPubPem)).toEqual({
        status: "INVALID_INPUT",
        reason: "Trusted verification public key must use Ed25519",
      });

      expect(() => createSignedKeyLifecycleManifest([], "bad\rkey", edPrivPem)).toThrow(/control or delimiter/i);
      const lcManifest = createSignedKeyLifecycleManifest([], "k-ed", edPrivPem);
      expect(verifySignedKeyLifecycleManifest([], lcManifest, "k-ed", rsaPubPem)).toEqual({
        status: "INVALID_INPUT",
        reason: "Trusted lifecycle verification public key must use Ed25519",
      });

      expect(() =>
        createSignedKeyRegistrySnapshot([], "bad\nkey", edPrivPem),
      ).toThrow(/control or newline/i);
      expect(() =>
        createSignedKeyRegistrySnapshot([], "k-rsa", rsaPrivPem),
      ).toThrow(/Ed25519/i);
    });

    it("produces key-order-independent canonical JSON hashes for report, graph, and package", () => {
      expect(canonicalizeJson({ b: 1, a: { d: 2, c: 3 } })).toBe(
        canonicalizeJson({ a: { c: 3, d: 2 }, b: 1 }),
      );
      const findingA: EvidenceFinding = {
        id: "f1",
        category: "landing-page",
        claim: "Public heading observed",
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION",
        sourceName: "Rival",
        observedAt: "2026-12-20T08:00:00Z",
        scope: "competitor",
        confidence: "medium",
        limitations: [],
      };
      const findingB = {
        limitations: [],
        confidence: "medium",
        scope: "competitor",
        observedAt: "2026-12-20T08:00:00Z",
        sourceName: "Rival",
        evidenceClass: "PUBLIC_OBSERVATION",
        sourcePlane: "PUBLIC_COMPETITOR",
        claim: "Public heading observed",
        category: "landing-page",
        id: "f1",
      } as EvidenceFinding;

      expect(buildEvidenceGraph([findingA]).graphSha256).toBe(buildEvidenceGraph([findingB]).graphSha256);

      const repA = buildExecutiveIntelligenceReport({
        runId: "r1",
        generatedAt: "2026-12-20T10:00:00Z",
        competitors: [{ domain: "rival.example" }],
        findings: [findingA],
      });
      const repB = buildExecutiveIntelligenceReport({
        runId: "r1",
        generatedAt: "2026-12-20T10:00:00Z",
        competitors: [{ domain: "rival.example" }],
        findings: [findingB],
      });
      expect(repA.reportSha256).toBe(repB.reportSha256);

      expect(() => buildEvidenceGraph([findingA, { ...findingA }])).toThrow(/Duplicate finding id/i);
    });

    it("neutralizes zero-width Unicode, pipe, and multiline CSV formula injections and strips Markdown BiDi/control chars", () => {
      const poisonedRec: ExplainableRecommendation = {
        id: "r1",
        channel: "landing_page",
        priorityTier: "P2",
        classification: "HYPOTHESIS_EXPERIMENT",
        title: "\u200B=HYPERLINK(\"http://evil.example\")\n=CMD|' /C calc'!A0",
        action: "|cmd|' /C calc'!A0",
        rationale: "test",
        evidenceIds: [],
        sourceReferences: [],
        confidence: "low",
        validationStep: "Safe\u202Ereverse\u0007bell",
        limitations: [],
      };
      const csv = exportRecommendationsToCsv([poisonedRec]);
      expect(csv).toContain(`"'\u200B=HYPERLINK(""http://evil.example"")\n'=CMD|' /C calc'!A0"`);
      expect(csv).toContain(`"'|cmd|' /C calc'!A0"`);

      const finding: EvidenceFinding = {
        id: "f-csv",
        category: "landing-page",
        claim: "\uFEFF=1+1\n+2+2",
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION",
        sourceName: "Rival\u202E",
        observedAt: "2026-12-20T08:00:00Z",
        scope: "competitor",
        confidence: "medium",
        limitations: [],
      };
      const findingsCsv = findingsToCsv([finding]);
      expect(findingsCsv).toContain(`"'\uFEFF=1+1\n'+2+2"`);

      const run: ResearchRun = {
        id: "run-md",
        createdAt: "2026-12-20T08:00:00Z",
        competitors: [{ domain: "rival.example" }],
        findings: [finding],
        warnings: ["warn\u202E\u0000"],
        unavailableSources: [],
      };
      const md = renderMarkdownReport(run);
      expect(md).not.toContain("\u202E");
      expect(md).not.toContain("\u0000");

      const execReport = buildExecutiveIntelligenceReport({
        runId: "md-exec",
        generatedAt: "2026-12-20T10:00:00Z",
        competitors: [{ domain: "rival.example" }],
        findings: [finding],
      });
      const execMd = exportExecutiveMarkdown(execReport);
      expect(execMd).not.toContain("\u202E");
    });

    it("deeply validates CompetitorDashboardContract and rejects poisoned elements or bad timestamps", () => {
      const execReport = buildExecutiveIntelligenceReport({
        runId: "dash-1",
        generatedAt: "2026-12-20T10:00:00Z",
        competitors: [{ domain: "rival.example" }],
        findings: [
          {
            id: "f1",
            category: "landing-page",
            claim: "Public heading observed",
            sourcePlane: "PUBLIC_COMPETITOR",
            evidenceClass: "PUBLIC_OBSERVATION",
            sourceName: "Rival",
            observedAt: "2026-12-20T08:00:00Z",
            scope: "competitor",
            confidence: "medium",
            limitations: [],
          },
        ],
      });
      const valid = buildDashboardContract(execReport);
      expect(validateDashboardContract(valid)).toEqual({ status: "VALID" });

      expect(validateDashboardContract({ ...valid, generatedAt: "not-a-timestamp" }).status).toBe("INVALID");
      expect(validateDashboardContract({ ...valid, evidenceTable: [{ bad: true }] as unknown as typeof valid.evidenceTable }).status).toBe("INVALID");
      expect(validateDashboardContract({ ...valid, kpis: { ...valid.kpis, verifiedObservationCount: -1 } }).status).toBe("INVALID");
      expect(validateDashboardContract({ ...valid, kpis: { ...valid.kpis, coverageScore: Number.NaN } }).status).toBe("INVALID");
      expect(validateDashboardContract({ ...valid, timelineSeries: [{ normalizedUrl: "x", snapshotId: "s", observedAt: "bad", changeStatus: "INITIAL", meaningfulContentSha256: "a".repeat(64) }] }).status).toBe("INVALID");
    });
  });
});
