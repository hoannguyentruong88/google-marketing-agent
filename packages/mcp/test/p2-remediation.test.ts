import { describe, expect, it } from "vitest";
import {
  analyzeGoogleAdsLandingAlignment,
  analyzeGscVisibilityOpportunities,
  analyzeLandingPageStructure,
  compareCustomerVsCompetitorCompatible,
  deduplicateOpportunities,
  observePublicTrackingTechnologies,
  scoreFindingsCoverage,
  scoreSourceCoverage,
  trackingObservationToFinding,
  type EvidenceFinding,
  type Opportunity,
} from "../src/competitor-intelligence/index.js";

describe("V1.60 Phase P2 Remediation Regression Suite (F-11, F-12, F-13, F-14, F-15)", () => {
  describe("F-11: Tracking observation ignores HTML comments and prose, enforces byte limit", () => {
    it("does not report vendors mentioned only in body prose or HTML comments", () => {
      const html = `<!doctype html>
      <html>
        <head>
          <!-- Old tag disabled: <script src="https://www.googletagmanager.com/gtm.js?id=GTM-COMMENT1"></script> -->
          <!-- G-COMMENT99 AW-123456789 -->
        </head>
        <body>
          <h1>Privacy First Platform</h1>
          <p>We do not use OneTrust, Cookiebot, Segment, or Google Tag Manager (GTM-PROSE123 / G-PROSE12345).</p>
          <p>Our documentation mentions ad_user_data and fbq('init', '000') only as plain text examples.</p>
        </body>
      </html>`;
      const report = observePublicTrackingTechnologies({
        snapshotId: "prose-1",
        url: "https://rival.example/privacy",
        observedAt: "2026-12-20T08:00:00Z",
        html,
      });
      expect(report.detectedTechnologies).toEqual([]);
      expect(report.hasGoogleMarketingStack).toBe(false);
      expect(report.hasObservedConsentSignal).toBe(false);
    });

    it("detects real tracking tags inside <script>, <noscript>, <iframe>, and <link> elements and emits partial coverage finding", () => {
      const html = `<!doctype html>
      <html>
        <head>
          <link rel="preconnect" href="https://cdn.cookielaw.org" />
          <script src="https://www.googletagmanager.com/gtm.js?id=GTM-REAL99"></script>
        </head>
        <body>
          <noscript><iframe src="https://www.googletagmanager.com/ns.html?id=GTM-REAL99"></iframe></noscript>
        </body>
      </html>`;
      const report = observePublicTrackingTechnologies({
        snapshotId: "real-1",
        url: "https://rival.example/",
        observedAt: "2026-12-20T08:00:00Z",
        html,
      });
      expect(report.detectedTechnologies.map((t) => t.vendor)).toEqual([
        "google_tag_manager",
        "onetrust_cmp",
      ]);
      const finding = trackingObservationToFinding(report, "f-trk");
      expect(finding.provenance?.coverageStatus).toBe("partial");
    });

    it("rejects oversized HTML documents exceeding 1 MiB byte bound", () => {
      const huge = `<html><body>${"x".repeat(1024 * 1024 + 16)}</body></html>`;
      expect(() =>
        observePublicTrackingTechnologies({
          snapshotId: "big-1",
          url: "https://rival.example/",
          observedAt: "2026-12-20T08:00:00Z",
          html: huge,
        }),
      ).toThrow(/maximum permitted byte limit/i);
    });
  });

  describe("F-12: Coverage scoring withholds numeric score without units and aggregates by canonical source", () => {
    it("withholds numeric score (null) for caller-declared complete without expectedUnits/observedUnits", () => {
      const report = scoreSourceCoverage([
        {
          sourceId: "ga4-unquantified",
          sourceType: "ga4",
          sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
          coverageStatus: "complete",
        },
      ]);
      expect(report.overallStatus).toBe("complete");
      expect(report.overallScore).toBeNull();
      expect(report.entries[0].score).toBeNull();
      expect(report.quantifiedSourceRatio).toBe(0);
    });

    it("aggregates duplicate findings from the same canonical source conservatively in scoreFindingsCoverage", () => {
      const f1: EvidenceFinding = {
        id: "dup-1",
        category: "landing-page",
        claim: "First scrape of rival pricing page",
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION",
        sourceName: "Rival Website",
        sourceUrl: "https://rival.example/pricing?utm_source=a",
        observedAt: "2026-12-20T08:00:00Z",
        scope: "competitor",
        confidence: "medium",
        limitations: [],
        provenance: {
          sourceRecordId: "run-1",
          sourceType: "public_page",
          collectedAt: "2026-12-20T08:01:00Z",
          coverageStatus: "complete",
        },
      };
      const f2: EvidenceFinding = {
        ...f1,
        id: "dup-2",
        sourceUrl: "https://rival.example/pricing?utm_source=b",
        limitations: ["Partial viewport"],
        provenance: {
          ...f1.provenance!,
          sourceRecordId: "run-2",
          coverageStatus: "partial",
        },
      };

      const report = scoreFindingsCoverage([f1, f2]);
      expect(report.counts).toEqual({ total: 1, complete: 0, partial: 1, unknown: 0 });
      expect(report.overallStatus).toBe("partial");
      expect(report.overallScore).toBeNull();
    });
  });

  describe("F-13: Google Ads finalUrl comparison normalizes tracking query parameters", () => {
    it("matches finalUrl with UTM/gclid parameters against the clean customer landing page URL", () => {
      const custLp = analyzeLandingPageStructure({
        snapshotId: "c1",
        url: "https://customer.example/demo",
        observedAt: "2026-12-20T08:00:00Z",
        html: `<html><head><title>Enterprise CRM Demo</title></head><body><h1>Enterprise CRM Demo</h1><button>Book a demo</button></body></html>`,
      });
      const alignment = analyzeGoogleAdsLandingAlignment({
        customerAd: {
          campaignId: "camp-1",
          adGroupId: "ag-1",
          adId: "ad-1",
          headlines: ["Enterprise CRM Demo", "Book a Demo"],
          descriptions: ["Schedule your CRM demo today"],
          finalUrl: "https://customer.example/demo?utm_source=google&utm_medium=cpc&gclid=abc123",
        },
        customerLandingPage: custLp,
      });
      expect(alignment.urlMatchesLandingPage).toBe(true);
      expect(alignment.recommendations.some((r) => /final URL/i.test(r))).toBe(false);
    });
  });

  describe("F-14: GSC numeric validation rejects NaN, Infinity, negative values, and clicks > impressions", () => {
    const dateRange = { start: "2026-12-01", end: "2026-12-20" };

    it("rejects NaN, Infinity, negative numbers, and clicks exceeding impressions", () => {
      const badRows = [
        { query: "crm", page: "https://customer.example/", clicks: Number.NaN, impressions: 100, ctr: 0.1, position: 5 },
        { query: "crm", page: "https://customer.example/", clicks: 10, impressions: Number.POSITIVE_INFINITY, ctr: 0.1, position: 5 },
        { query: "crm", page: "https://customer.example/", clicks: 10, impressions: 100, ctr: Number.NaN, position: 5 },
        { query: "crm", page: "https://customer.example/", clicks: 10, impressions: 100, ctr: 0.1, position: Number.POSITIVE_INFINITY },
        { query: "crm", page: "https://customer.example/", clicks: 150, impressions: 100, ctr: 0.5, position: 3 },
      ];
      for (const row of badRows) {
        expect(() =>
          analyzeGscVisibilityOpportunities({ dateRange, customerRows: [row] }),
        ).toThrow(/Invalid customer GSC row/i);
      }

      expect(() =>
        analyzeGscVisibilityOpportunities({ dateRange, customerRows: [], minImpressions: Number.NaN }),
      ).toThrow(/minImpressions/i);
      expect(() =>
        analyzeGscVisibilityOpportunities({ dateRange, customerRows: [], lowCtrThreshold: 1.5 }),
      ).toThrow(/lowCtrThreshold/i);
    });
  });

  describe("F-15 & Compatible Comparison: Opportunity dedup preserves distinct categories and comparison validates referenceTime/conflicts", () => {
    it("does not collapse distinct categories sharing the same canonical competitor URL", () => {
      const baseDims = {
        intent: "crm demo",
        market: "US",
        device: "desktop" as const,
        dateRange: { start: "2026-12-01", end: "2026-12-20" },
        measurement: "presence",
      };
      const pricingFinding: EvidenceFinding = {
        id: "f-price",
        category: "pricing",
        comparison: baseDims,
        claim: "Rival publishes transparent pricing on demo page",
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION",
        sourceName: "Rival Website",
        sourceUrl: "https://rival.example/demo",
        observedAt: "2026-12-20T08:00:00Z",
        scope: "competitor",
        confidence: "medium",
        limitations: [],
      };
      const trackingFinding: EvidenceFinding = {
        ...pricingFinding,
        id: "f-track",
        category: "tracking",
        claim: "Rival loads consent mode on demo page",
      };

      const oppPricing: Opportunity = {
        title: "Review opportunity: pricing (crm demo; US; desktop)",
        rationale: "Pricing gap",
        evidenceIds: ["f-price"],
        impactHypothesis: "Test pricing visibility",
        validationStep: "A/B test",
        confidence: "medium",
      };
      const oppTracking: Opportunity = {
        title: "Review opportunity: tracking (crm demo; US; desktop)",
        rationale: "Tracking gap",
        evidenceIds: ["f-track"],
        impactHypothesis: "Verify consent tags",
        validationStep: "GTM preview",
        confidence: "medium",
      };

      const deduped = deduplicateOpportunities([oppPricing, oppTracking], [pricingFinding, trackingFinding]);
      expect(deduped).toHaveLength(2);
    });

    it("rejects invalid referenceTime even when findings are empty and caps confidence when compatible findings conflict", () => {
      expect(() => compareCustomerVsCompetitorCompatible([], "not-a-timestamp")).toThrow(/Invalid referenceTime/i);

      const dims = {
        intent: "demo",
        market: "US",
        device: "desktop" as const,
        dateRange: { start: "2026-12-01", end: "2026-12-20" },
        measurement: "clicks",
      };
      const cust1: EvidenceFinding = {
        id: "c1",
        category: "search",
        comparison: dims,
        value: 100,
        claim: "GSC clicks",
        sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
        evidenceClass: "VERIFIED",
        sourceName: "GSC",
        observedAt: "2026-12-20T08:00:00Z",
        scope: "customer",
        confidence: "high",
        limitations: [],
        provenance: { sourceRecordId: "gsc-1", sourceType: "gsc", collectedAt: "2026-12-20T08:05:00Z", coverageStatus: "complete", measurementDefinition: "clicks" },
      };
      const cust2: EvidenceFinding = {
        ...cust1,
        id: "c2",
        value: 500,
        sourceName: "Google Ads",
        provenance: { sourceRecordId: "ads-1", sourceType: "google_ads", collectedAt: "2026-12-20T08:05:00Z", coverageStatus: "complete", measurementDefinition: "clicks" },
      };
      const comp: EvidenceFinding = {
        id: "r1",
        category: "search",
        comparison: dims,
        claim: "Public competitor page",
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION",
        sourceName: "Rival Website",
        sourceUrl: "https://rival.example/demo",
        observedAt: "2026-12-20T08:00:00Z",
        scope: "competitor",
        confidence: "medium",
        limitations: [],
        provenance: { sourceRecordId: "pub-1", sourceType: "public_page", collectedAt: "2026-12-20T08:05:00Z", coverageStatus: "complete", measurementDefinition: "clicks" },
      };

      const res = compareCustomerVsCompetitorCompatible([cust1, cust2, comp], "2026-12-20T10:00:00+02:00");
      expect(res.referenceTime).toBe("2026-12-20T08:00:00.000Z");
      expect(res.compatibleComparisons).toHaveLength(1);
      expect(res.compatibleComparisons[0].calibratedConfidence).toBe("low");
    });
  });
});
