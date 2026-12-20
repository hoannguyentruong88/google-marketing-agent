import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import {
  analyzeCtaAndMessagingChanges,
  analyzeGa4MeasurementGaps,
  analyzeGoogleAdsLandingAlignment,
  analyzeGscVisibilityOpportunities,
  analyzeGtmImplementationObservations,
  analyzeLandingPageStructure,
  buildCompetitorSnapshotHistory,
  buildDashboardContract,
  buildExecutiveIntelligenceReport,
  buildRecommendationPackage,
  compareCustomerVsCompetitorCompatible,
  compareIntentAndContentStructure,
  createSignedEvidenceManifest,
  detectCompetitorPageChanges,
  exportExecutiveMarkdown,
  exportRecommendationsToCsv,
  exportReportAsCanonicalJson,
  exportReportAsNdjson,
  fingerprintPublicPageSnapshot,
  landingPageAnalysisToFinding,
  observePublicTrackingTechnologies,
  scoreCompetitorChangeSignificance,
  trackingObservationToFinding,
  validateDashboardContract,
  verifySignedEvidenceManifestWithRegistry,
  type EvidenceFinding,
} from "../src/competitor-intelligence/index.js";

const compHtmlDec01 = `<!doctype html>
<html>
  <head>
    <title>Rival CRM - Free Trial</title>
    <meta name="description" content="Start free with Rival CRM">
    <link rel="canonical" href="https://rival.example/demo?utm_source=ads">
    <script src="https://www.googletagmanager.com/gtm.js?id=GTM-RIVAL1"></script>
  </head>
  <body>
    <h1>Grow sales faster</h1>
    <h2>Pricing Plans</h2>
    <h2>FAQ</h2>
    <p>Trusted by 2,000 teams. Start free with no credit card.</p>
    <form><input type="email" /><button>Start free trial</button></form>
  </body>
</html>`;

const compHtmlDec20 = `<!doctype html>
<html>
  <head>
    <title>Rival CRM - Enterprise AI Platform</title>
    <meta name="description" content="AI-powered enterprise CRM">
    <link rel="canonical" href="https://rival.example/demo">
    <script src="https://www.googletagmanager.com/gtm.js?id=GTM-RIVAL1"></script>
    <script>gtag('consent', 'default', { ad_user_data: 'denied' });</script>
  </head>
  <body>
    <h1>Enterprise AI workflow automation</h1>
    <h2>Pricing Plans</h2>
    <h2>FAQ</h2>
    <p>SOC 2 security and dedicated support for global scale.</p>
    <form><input type="email" /><button>Book a demo</button></form>
    <a href="/sales">Contact sales</a>
  </body>
</html>`;

const custHtml = `<!doctype html>
<html>
  <head><title>Customer CRM</title></head>
  <body>
    <h1>Simple CRM software</h1>
    <form><input type="email" /><button>Book a demo</button></form>
  </body>
</html>`;

describe("V1.56–V1.60 reporting, contracts, exports and E2E security readiness", () => {
  it("runs the full V1.34–V1.60 pipeline deterministically with cryptographic verification and exports", () => {
    const refTime = "2026-12-20T12:00:00.000Z";
    const custLp = analyzeLandingPageStructure({
      snapshotId: "cust-lp-1",
      url: "https://customer.example/demo",
      observedAt: "2026-12-20T09:00:00+00:00",
      html: custHtml,
    });
    const compLp = analyzeLandingPageStructure({
      snapshotId: "comp-lp-2",
      url: "https://rival.example/demo",
      observedAt: "2026-12-20T09:00:00+00:00",
      html: compHtmlDec20,
    });
    const compTracking = observePublicTrackingTechnologies({
      snapshotId: "comp-lp-2",
      url: "https://rival.example/demo",
      observedAt: "2026-12-20T09:00:00+00:00",
      html: compHtmlDec20,
    });
    const intentComp = compareIntentAndContentStructure({
      intent: "enterprise crm demo",
      market: "US",
      device: "desktop",
      customerPage: custLp,
      competitorPages: [compLp],
    });
    expect(intentComp.structuralGaps.length).toBeGreaterThan(0);

    const history = buildCompetitorSnapshotHistory([
      { snapshotId: "r-1", url: "https://rival.example/demo", observedAt: "2026-12-01T09:00:00Z", html: compHtmlDec01 },
      { snapshotId: "r-2", url: "https://rival.example/demo", observedAt: "2026-12-20T09:00:00Z", html: compHtmlDec20 },
    ]);
    const pageChange = detectCompetitorPageChanges(
      { snapshotId: "r-1", url: "https://rival.example/demo", observedAt: "2026-12-01T09:00:00Z", html: compHtmlDec01 },
      { snapshotId: "r-2", url: "https://rival.example/demo", observedAt: "2026-12-20T09:00:00Z", html: compHtmlDec20 },
    );
    const msgChange = analyzeCtaAndMessagingChanges(
      { snapshotId: "r-1", url: "https://rival.example/demo", observedAt: "2026-12-01T09:00:00Z", html: compHtmlDec01 },
      { snapshotId: "r-2", url: "https://rival.example/demo", observedAt: "2026-12-20T09:00:00Z", html: compHtmlDec20 },
    );
    const significance = scoreCompetitorChangeSignificance(pageChange, msgChange);

    const adsAlignment = analyzeGoogleAdsLandingAlignment({
      customerAd: {
        campaignId: "c-1",
        adGroupId: "ag-1",
        adId: "ad-1",
        headlines: ["Enterprise AI CRM", "Book a Demo"],
        descriptions: ["Scale pipeline visibility"],
        finalUrl: "https://customer.example/demo",
      },
      customerLandingPage: custLp,
      publicCompetitorPages: [compLp],
      evidenceIds: ["cust-gsc-1"],
    });
    const ga4Gaps = analyzeGa4MeasurementGaps({
      customerGa4: { propertyId: "properties/999", keyEvents: [], linkedGoogleAds: false },
      customerLandingPage: custLp,
      evidenceIds: ["cust-gsc-1"],
    });
    const gtmObs = analyzeGtmImplementationObservations({
      customerGtm: {
        containerId: "GTM-CUST99",
        hasConversionLinker: false,
        hasGoogleAdsConversionTag: true,
        hasGa4ConfigurationTag: true,
        hasConsentModeConfigured: false,
      },
      publicCompetitorTracking: [compTracking],
      evidenceIds: ["cust-gsc-1"],
    });
    const gscOpps = analyzeGscVisibilityOpportunities({
      dateRange: { start: "2026-12-01", end: "2026-12-20" },
      customerRows: [
        { query: "enterprise crm demo", page: "https://customer.example/demo", clicks: 20, impressions: 1500, ctr: 0.0133, position: 7.2 },
      ],
      customerLandingPages: [custLp],
      publicCompetitorPages: [compLp],
      evidenceIds: ["cust-gsc-1"],
    });

    const comparison = {
      intent: "enterprise crm demo",
      market: "US",
      device: "desktop" as const,
      dateRange: { start: "2026-12-01", end: "2026-12-20" },
      measurement: "page presence",
    };

    const findings: EvidenceFinding[] = [
      {
        id: "cust-gsc-1",
        category: "landing-page",
        comparison,
        claim: "Customer demo page observed in GSC",
        sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
        evidenceClass: "VERIFIED",
        sourceName: "Google Search Console",
        observedAt: "2026-12-20T09:00:00+00:00",
        scope: "customer",
        confidence: "high",
        limitations: [],
        provenance: {
          sourceRecordId: "gsc-demo-1",
          sourceType: "gsc",
          collectedAt: "2026-12-20T09:05:00+00:00",
          coverageStatus: "complete",
          measurementDefinition: "page presence",
        },
      },
      {
        ...landingPageAnalysisToFinding(compLp, "comp-lp-finding"),
        category: "landing-page",
        comparison,
        provenance: {
          sourceRecordId: "pub-lp-demo-2",
          sourceType: "public_page",
          collectedAt: "2026-12-20T09:05:00.000Z",
          coverageStatus: "complete",
          measurementDefinition: "page presence",
        },
      },
      trackingObservationToFinding(compTracking, "comp-track-finding"),
    ];

    const compatible = compareCustomerVsCompetitorCompatible(findings, refTime);
    expect(compatible.compatibleComparisons).toHaveLength(1);

    const execReport = buildExecutiveIntelligenceReport({
      runId: "e2e-v160",
      generatedAt: refTime,
      competitors: [{ domain: "rival.example" }],
      findings,
      snapshotHistories: [history],
      changeSignificanceScores: [significance],
      googleAdsAlignments: [adsAlignment],
      ga4GapReports: [ga4Gaps],
      gtmReports: [gtmObs],
      gscReports: [gscOpps],
    });

    expect(execReport.reportSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(execReport.summaryCounts.verifiedObservations).toBe(1);
    expect(execReport.summaryCounts.publicObservations).toBe(2);
    expect(execReport.summaryCounts.verifiedActions).toBeGreaterThan(0);
    expect(execReport.summaryCounts.hypothesisExperiments).toBeGreaterThan(0);

    const recPkg = buildRecommendationPackage(execReport.recommendations, findings, { failOnUnresolvedEvidence: true });
    expect(recPkg.unresolvedEvidenceLinkCount).toBe(0);
    expect(recPkg.verifiedCustomerActions.length).toBeGreaterThan(0);
    expect(recPkg.competitiveHypotheses.length).toBeGreaterThan(0);
    expect(recPkg.packageSha256).toMatch(/^[a-f0-9]{64}$/);

    const dashboard = buildDashboardContract(execReport);
    expect(validateDashboardContract(dashboard)).toEqual({ status: "VALID" });
    expect(dashboard.kpis.highSignificanceChangeCount).toBe(1);
    expect(dashboard.timelineSeries).toHaveLength(2);
    expect(dashboard.evidenceTable).toHaveLength(3);

    const jsonA = exportReportAsCanonicalJson(execReport);
    const jsonB = exportReportAsCanonicalJson(execReport);
    expect(jsonA).toBe(jsonB);

    const ndjsonLines = exportReportAsNdjson(execReport).split("\n").map(line => JSON.parse(line));
    expect(ndjsonLines[0].recordType).toBe("report_header");
    expect(ndjsonLines.some(l => l.recordType === "evidence")).toBe(true);
    expect(ndjsonLines.some(l => l.recordType === "recommendation")).toBe(true);

    const csv = exportRecommendationsToCsv(execReport.recommendations);
    expect(csv.split("\n")[0]).toContain("priorityTier");

    const markdown = exportExecutiveMarkdown(execReport);
    expect(markdown).toContain("## Evidence Graph & Integrity Summary");
    expect(markdown).toContain("## Recommendations (Separated by Classification)");

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const privPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    const manifest = createSignedEvidenceManifest(findings, "e2e-key-1", privPem);
    const verified = verifySignedEvidenceManifestWithRegistry(
      findings,
      manifest,
      [{
        keyId: "e2e-key-1",
        algorithm: "Ed25519",
        publicKeyPem: pubPem,
        status: "ACTIVE",
        validFrom: "2026-01-01T00:00:00.000Z",
        validUntil: "2027-01-01T00:00:00.000Z",
      }],
      refTime,
    );
    expect(verified).toMatchObject({ status: "VERIFIED", keyId: "e2e-key-1" });
  });

  it("enforces security readiness guardrails across exports, URLs, KPI fabrication, and malformed contracts", () => {
    expect(() => fingerprintPublicPageSnapshot({
      snapshotId: "ssrf",
      url: "http://169.254.169.254/latest/meta-data/",
      observedAt: "2026-12-20T09:00:00Z",
      html: "<html></html>",
    })).toThrow();

    const csv = exportRecommendationsToCsv([{
      id: "rec-1",
      channel: "landing_page",
      priorityTier: "P2",
      classification: "HYPOTHESIS_EXPERIMENT",
      title: "=HYPERLINK(\"https://evil.example\",\"click\")",
      action: "+SUM(1,2)",
      rationale: "test",
      evidenceIds: [],
      sourceReferences: [],
      confidence: "low",
      validationStep: "@cmd",
      limitations: [],
    }]);
    expect(csv).toContain("'=HYPERLINK");
    expect(csv).toContain("'+SUM");
    expect(csv).toContain("'@cmd");

    const execReport = buildExecutiveIntelligenceReport({
      runId: "sec-md",
      generatedAt: "2026-12-20T12:00:00Z",
      competitors: [],
      findings: [{
        id: "f-xss",
        category: "landing-page",
        claim: "<img src=x onerror=alert(1)>",
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION",
        sourceName: "Website",
        observedAt: "2026-12-20T10:00:00Z",
        scope: "competitor",
        confidence: "low",
        limitations: [],
      }],
    });
    const md = exportExecutiveMarkdown(execReport);
    expect(md).toContain("\\<img src=x onerror=alert\\(1\\)\\>");
    expect(md).not.toMatch(/(?<!\\)<img/);

    expect(validateDashboardContract(null)).toMatchObject({ status: "INVALID" });
    expect(validateDashboardContract({ schemaVersion: "wrong" })).toMatchObject({ status: "INVALID" });
    const validDashboard = buildDashboardContract(execReport);
    expect(validateDashboardContract({ ...validDashboard, reportSha256: "not-a-sha" })).toMatchObject({ status: "INVALID" });

    expect(() => buildRecommendationPackage([{
      id: "broken-rec",
      channel: "cross_channel",
      priorityTier: "P2",
      classification: "HYPOTHESIS_EXPERIMENT",
      title: "Test",
      action: "Test",
      rationale: "Test",
      evidenceIds: ["missing-evidence-id"],
      sourceReferences: [],
      confidence: "low",
      validationStep: "Test",
      limitations: [],
    }], [], { failOnUnresolvedEvidence: true })).toThrow("unresolved evidence ID");
  });
});
