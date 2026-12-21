import { describe, expect, it } from "vitest";
import {
  analyzeGa4MeasurementGaps,
  analyzeGoogleAdsLandingAlignment,
  analyzeGscVisibilityOpportunities,
  analyzeGtmImplementationObservations,
  analyzeLandingPageStructure,
  compareCustomerVsCompetitorCompatible,
  observePublicTrackingTechnologies,
  type EvidenceFinding,
} from "../src/competitor-intelligence/index.js";

const customerLanding = analyzeLandingPageStructure({
  snapshotId: "cust-lp-1",
  url: "https://customer.example/demo",
  observedAt: "2026-12-20T08:00:00Z",
  html: `<html><head><title>B2B CRM Platform</title></head><body><h1>B2B CRM Software</h1><form><input type="email"/><button>Book a demo</button></form></body></html>`,
});

const competitorLanding = analyzeLandingPageStructure({
  snapshotId: "comp-lp-1",
  url: "https://rival.example/demo",
  observedAt: "2026-12-20T08:00:00Z",
  html: `<html><head><title>Rival CRM Pricing & FAQ</title></head><body><h1>Enterprise CRM</h1><h2>Pricing Plans</h2><h2>FAQ</h2><form><input type="email"/><button>Book a demo</button></form></body></html>`,
});

describe("V1.46–V1.50 Google Marketing analysis", () => {
  it("V1.46 analyzes customer Google Ads messaging and landing-page alignment without competitor private access", () => {
    const alignment = analyzeGoogleAdsLandingAlignment({
      customerAd: {
        campaignId: "camp-1",
        adGroupId: "ag-1",
        adId: "ad-1",
        headlines: ["B2B CRM Software", "Book a Demo Today"],
        descriptions: ["Automated enterprise pipeline management"],
        finalUrl: "https://customer.example/demo",
      },
      customerLandingPage: customerLanding,
      publicCompetitorPages: [competitorLanding],
    });
    expect(alignment.urlMatchesLandingPage).toBe(true);
    expect(alignment.ctaCategoryAligned).toBe(true);
    expect(alignment.matchedTerms).toEqual(expect.arrayContaining(["b2b", "crm", "software"]));
    expect(alignment.publicCompetitorComparisonNotes[0]).toContain("pricing cues");
    expect(alignment.boundaryNotice).toContain("competitor private Google Ads accounts");
  });

  it("V1.47 detects customer GA4 measurement gaps relative to customer landing-page forms and links", () => {
    const report = analyzeGa4MeasurementGaps({
      customerGa4: {
        propertyId: "properties/12345",
        keyEvents: [],
        linkedGoogleAds: false,
        linkedSearchConsole: false,
        enhancedMeasurementEnabled: false,
      },
      customerLandingPage: customerLanding,
    });
    expect(report.gaps.map(g => g.code)).toEqual(expect.arrayContaining([
      "MISSING_LEAD_KEY_EVENT",
      "MISSING_CTA_CONVERSION_EVENT",
      "MISSING_ADS_LINK",
      "MISSING_GSC_LINK",
      "ENHANCED_MEASUREMENT_DISABLED",
    ]));
    expect(report.boundaryNotice).toContain("competitor private GA4 properties");
  });

  it("V1.48 audits customer GTM hygiene alongside passive public competitor tracking cues", () => {
    const compTracking = observePublicTrackingTechnologies({
      snapshotId: "t1",
      url: "https://rival.example/demo",
      observedAt: "2026-12-20T08:00:00Z",
      html: `<script src="https://www.googletagmanager.com/gtm.js?id=GTM-XYZ999"></script>`,
    });
    const report = analyzeGtmImplementationObservations({
      customerGtm: {
        containerId: "GTM-CUST123",
        hasConversionLinker: false,
        hasGoogleAdsConversionTag: true,
        hasGa4ConfigurationTag: true,
        hasConsentModeConfigured: false,
        duplicateContainerIds: ["GTM-CUST123"],
      },
      publicCompetitorTracking: [compTracking],
    });
    expect(report.findings.map(f => f.code)).toEqual(expect.arrayContaining([
      "MISSING_CONVERSION_LINKER",
      "MISSING_CONSENT_MODE",
      "DUPLICATE_CONTAINERS",
      "COMPETITOR_PUBLIC_STACK_CUE",
    ]));
    expect(report.competitorPublicVendorsObserved).toEqual(["google_tag_manager"]);
    expect(report.boundaryNotice).toContain("competitor private GTM containers");
  });

  it("V1.49 identifies customer GSC striking-distance, low-CTR, and content-gap opportunities", () => {
    const report = analyzeGscVisibilityOpportunities({
      dateRange: { start: "2026-12-01", end: "2026-12-20" },
      customerRows: [
        { query: "b2b crm demo", page: "https://customer.example/demo", clicks: 15, impressions: 1200, ctr: 0.0125, position: 8.4 },
        { query: "brand crm login", page: "https://customer.example/demo", clicks: 10, impressions: 800, ctr: 0.0125, position: 2.1 },
      ],
      customerLandingPages: [customerLanding],
      publicCompetitorPages: [competitorLanding],
    });
    expect(report.opportunities.map(o => o.type)).toEqual(expect.arrayContaining([
      "STRIKING_DISTANCE_RANK",
      "CONTENT_STRUCTURE_GAP",
      "HIGH_IMPRESSION_LOW_CTR",
    ]));
    expect(report.boundaryNotice).toContain("competitor private GSC");
  });

  it("V1.50 compares customer vs competitor using strictly compatible evidence only and rejects incompatible records", () => {
    const dims = {
      intent: "demo",
      market: "US",
      device: "desktop" as const,
      dateRange: { start: "2026-12-01", end: "2026-12-20" },
      measurement: "page presence",
    };
    const findings: EvidenceFinding[] = [
      {
        id: "cust-ok",
        category: "landing-page",
        comparison: dims,
        claim: "Customer demo page live",
        sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
        evidenceClass: "VERIFIED",
        sourceName: "GSC",
        observedAt: "2026-12-20T10:00:00Z",
        scope: "customer",
        confidence: "high",
        limitations: [],
        provenance: { sourceRecordId: "g1", sourceType: "gsc", collectedAt: "2026-12-20T10:05:00Z", coverageStatus: "complete", measurementDefinition: "page presence" },
      },
      {
        id: "comp-ok",
        category: "landing-page",
        comparison: dims,
        claim: "Competitor demo page live",
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION",
        sourceName: "Website",
        sourceUrl: "https://rival.example/demo",
        observedAt: "2026-12-20T10:00:00Z",
        scope: "competitor",
        confidence: "medium",
        limitations: [],
        provenance: { sourceRecordId: "p1", sourceType: "public_page", collectedAt: "2026-12-20T10:05:00Z", coverageStatus: "complete", measurementDefinition: "page presence" },
      },
      {
        id: "comp-wrong-period",
        category: "landing-page",
        comparison: { ...dims, dateRange: { start: "2026-11-01", end: "2026-11-30" } },
        claim: "Older competitor observation",
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION",
        sourceName: "Website",
        observedAt: "2026-11-30T10:00:00Z",
        scope: "competitor",
        confidence: "medium",
        limitations: [],
      },
      {
        id: "comp-bad-kpi",
        category: "ads",
        comparison: dims,
        claim: "Competitor ROAS is 9x",
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION",
        sourceName: "Website",
        observedAt: "2026-12-20T10:00:00Z",
        scope: "competitor",
        confidence: "low",
        limitations: [],
      },
    ];

    const report = compareCustomerVsCompetitorCompatible(findings, "2026-12-20T12:00:00Z");
    expect(report.compatibleComparisons).toHaveLength(1);
    expect(report.compatibleComparisons[0]).toMatchObject({
      customerEvidenceIds: ["cust-ok"],
      competitorEvidenceIds: ["comp-ok"],
      calibratedConfidence: "medium",
    });
    expect(report.rejectedFindings.map(r => r.findingId)).toEqual(["comp-bad-kpi", "comp-wrong-period"]);
  });
});
