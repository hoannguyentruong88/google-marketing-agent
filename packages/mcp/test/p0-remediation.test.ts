import { describe, expect, it } from "vitest";
import { AccountStore } from "../src/core/context.js";
import { registerAll } from "../src/server.js";
import { fakeServer } from "./fakes.js";
import {
  assertEvidencePolicy,
  assertNoUnsupportedCompetitorKpiClaim,
  buildCompetitorIntelligenceReport,
  buildExecutiveIntelligenceReport,
  createFinding,
  fetchPinnedPublicPage,
  normalizePublicHttpUrl,
  PUBLIC_FETCH_LIMITS,
  validatePinnedTransportResponse,
  type EvidenceFinding,
  type PinnedPublicRequestPlan,
} from "../src/competitor-intelligence/index.js";

describe("Phase P0 remediation regression tests (F-01, F-02, F-03, F-06)", () => {
  describe("F-01: unconditional evidenceClass & scope compatibility even without provenance", () => {
    it("rejects PUBLIC_COMPETITOR + VERIFIED in createFinding, assertEvidencePolicy, MCP tools, and reports", async () => {
      expect(() => createFinding({
        id: "bypass-1",
        category: "ads",
        claim: "Public landing page observed",
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "VERIFIED",
        sourceName: "Public page",
        scope: "competitor",
        confidence: "high",
      })).toThrow(/incompatible with source plane/);

      expect(() => assertEvidencePolicy({
        sourcePlane: "USER_SUPPLIED",
        evidenceClass: "VERIFIED",
        scope: "market",
        claim: "Unverified analyst claim",
      })).toThrow(/incompatible with source plane/);

      expect(() => assertEvidencePolicy({
        sourcePlane: "THIRD_PARTY_PROVIDER",
        evidenceClass: "VERIFIED",
        scope: "market",
        claim: "Third-party estimate",
      })).toThrow(/incompatible with source plane/);

      expect(() => assertEvidencePolicy({
        sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
        evidenceClass: "PUBLIC_OBSERVATION",
        scope: "customer",
        claim: "Customer observation",
      })).toThrow(/incompatible with source plane/);

      const rawFinding: EvidenceFinding = {
        id: "raw-bypass",
        category: "ads",
        claim: "Public page observed",
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "VERIFIED",
        sourceName: "Website",
        observedAt: "2026-12-20T10:00:00Z",
        scope: "competitor",
        confidence: "high",
        limitations: [],
      };
      expect(() => buildCompetitorIntelligenceReport({
        runId: "r-f01",
        generatedAt: "2026-12-20T12:00:00Z",
        competitors: [],
        findings: [rawFinding],
      })).toThrow(/incompatible with source plane/);

      const server = fakeServer();
      registerAll(server as any, new AccountStore({ config: { accounts: {} }, credentials: { clientId: "i", clientSecret: "s", refreshToken: "r" } }));
      const mcpResult = await server.tools.competitor_compare.handler({ findings: [rawFinding] });
      expect(mcpResult.content[0].text).toContain("incompatible with source plane");
    });

    it("blocks KPI guardrail evasion via zero-width Unicode characters, abbreviations, and user-supplied competitor claims", () => {
      expect(() => assertNoUnsupportedCompetitorKpiClaim("Competitor R\u200bOAS is 5x")).toThrow();
      expect(() => assertNoUnsupportedCompetitorKpiClaim("Competitor CAC is $45")).toThrow();
      expect(() => assertNoUnsupportedCompetitorKpiClaim("Competitor CVR is 4.2%")).toThrow();
      expect(() => assertEvidencePolicy({
        sourcePlane: "USER_SUPPLIED",
        evidenceClass: "INFERENCE",
        scope: "competitor",
        claim: "Competitor monthly ad-spend is $50k",
      })).toThrow(/financial or performance KPIs/);
    });
  });

  describe("F-02: defense-in-depth validation inside fetchPinnedPublicPage and validatePinnedTransportResponse", () => {
    const validPlan = (overrides: Partial<PinnedPublicRequestPlan> = {}): PinnedPublicRequestPlan => ({
      url: "https://competitor.example/page",
      hostname: "competitor.example",
      protocol: "https:",
      port: 443,
      connectAddress: "93.184.216.34",
      hostHeader: "competitor.example",
      tlsServername: "competitor.example",
      redirectMode: "manual",
      timeoutMs: PUBLIC_FETCH_LIMITS.timeoutMs,
      maxResponseBytes: PUBLIC_FETCH_LIMITS.maxBytes,
      ...overrides,
    });

    it.each([
      ["loopback IPv4", { connectAddress: "127.0.0.1" }],
      ["cloud metadata IPv4", { connectAddress: "169.254.169.254" }],
      ["RFC1918 10.x", { connectAddress: "10.0.0.5" }],
      ["non-standard port", { url: "https://competitor.example:8443/page", port: 8443, hostHeader: "competitor.example:8443" }],
      ["oversized timeoutMs", { timeoutMs: PUBLIC_FETCH_LIMITS.timeoutMs + 1 }],
      ["oversized maxResponseBytes", { maxResponseBytes: PUBLIC_FETCH_LIMITS.maxBytes + 1 }],
      ["unsafe URL host", { url: "http://metadata.google.internal/", hostname: "metadata.google.internal", protocol: "http:" as const, port: 80, hostHeader: "metadata.google.internal" }],
      ["non-manual redirectMode", { redirectMode: "follow" as never }],
    ])("rejects %s directly inside unmocked fetchPinnedPublicPage", async (_label, overrides) => {
      const result = await fetchPinnedPublicPage(validPlan(overrides));
      expect(result.status).toBe("REJECTED");
    });

    it("rejects private connectedAddress inside validatePinnedTransportResponse", () => {
      const loopbackPlan = validPlan({ connectAddress: "127.0.0.1" });
      const res = validatePinnedTransportResponse(loopbackPlan, {
        requestedUrl: loopbackPlan.url,
        responseUrl: loopbackPlan.url,
        connectedAddress: "127.0.0.1",
        statusCode: 200,
        elapsedMs: 10,
        bodyBytes: 10,
        contentType: "text/html",
        tlsAuthorized: true,
        redirectCount: 0,
      });
      expect(res.status).toBe("REJECT");
    });
  });

  describe("F-03: trailing-dot, .internal, and single-label unsafe host rejection", () => {
    it.each([
      "http://localhost./",
      "https://localhost.localdomain./",
      "http://metadata.google.internal/computeMetadata/v1/",
      "https://metadata.goog/",
      "http://internal/",
      "http://redis/",
      "https://service.internal/",
      "https://host.home.arpa/",
      "https://app.intranet/",
      "https://portal.corp/",
      "https://printer.lan/",
      "https://example.com./",
    ])("rejects unsafe host URL %s", (url) => {
      expect(() => normalizePublicHttpUrl(url)).toThrow();
    });
  });

  describe("F-06: single-pass normalized findings produce identical recordSha256 across coreReport and evidenceGraph", () => {
    it("aligns recordSha256 for findings with non-UTC timezone offsets and padded provenance fields", () => {
      const tzFinding: EvidenceFinding = {
        id: "tz-1",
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
          sourceRecordId: "  rec-1  ",
          sourceType: "ga4",
          collectedAt: "2026-12-20T15:05:00+07:00",
          coverageStatus: "complete",
          measurementDefinition: "  sessions  ",
        },
      };
      const execReport = buildExecutiveIntelligenceReport({
        runId: "r-f06",
        generatedAt: "2026-12-20T12:00:00Z",
        competitors: [],
        findings: [tzFinding],
      });
      expect(execReport.coreReport.verifiedObservations[0].recordSha256).toBe(
        execReport.evidenceGraph.evidenceNodes[0].recordSha256,
      );
      expect(execReport.evidenceGraph.evidenceNodes[0].observedAt).toBe("2026-12-20T08:00:00.000Z");
    });
  });
});
