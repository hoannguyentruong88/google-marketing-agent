import { describe, expect, it } from "vitest";
import {
  analyzeCtaAndMessagingChanges,
  analyzeLandingPageStructure,
  buildOpportunityMatrix,
  classifyCtaText,
  compareIntentAndContentStructure,
  landingPageAnalysisToFinding,
  observePublicTrackingTechnologies,
  prioritizeOpportunitiesWithEvidence,
  trackingObservationToFinding,
  type EvidenceFinding,
} from "../src/competitor-intelligence/index.js";

const competitorHtmlV1 = `<!doctype html>
<html>
  <head>
    <title>Rival CRM - Self-Serve Sales Platform</title>
    <meta name="description" content="Start free with Rival CRM">
    <link rel="canonical" href="https://rival.example/demo">
    <script src="https://www.googletagmanager.com/gtm.js?id=GTM-AB12CD"></script>
    <script>gtag('config', 'G-12345678AB'); gtag('consent', 'default', { ad_user_data: 'denied' });</script>
  </head>
  <body>
    <h1>Grow sales faster</h1>
    <h2>Transparent Pricing</h2>
    <h2>Frequently Asked Questions</h2>
    <p>Trusted by 1,000 teams. SOC 2 certified encryption. Start free with no credit card.</p>
    <form><input type="email" name="work_email" /><button>Start free trial</button></form>
    <a href="/pricing">View plans</a>
    <a href="https://partner.example/blog">Partner blog</a>
    <img src="/hero.png" alt="Hero" />
    <img src="/badge.png" />
  </body>
</html>`;

const competitorHtmlV2 = `<!doctype html>
<html>
  <head>
    <title>Rival CRM - Enterprise AI Revenue Platform</title>
    <meta name="description" content="AI-powered CRM for global scale">
    <link rel="canonical" href="https://rival.example/demo">
  </head>
  <body>
    <h1>Enterprise AI workflow automation</h1>
    <p>Dedicated support and enterprise security for global scale.</p>
    <a href="/demo">Book a demo</a>
    <a href="/sales">Contact sales</a>
  </body>
</html>`;

const customerHtml = `<!doctype html>
<html>
  <head><title>Our CRM Platform</title></head>
  <body>
    <h1>Simple CRM for teams</h1>
    <p>Manage your pipeline easily.</p>
    <a href="/signup">Sign up</a>
  </body>
</html>`;

describe("V1.41–V1.45 advanced competitor intelligence", () => {
  it("V1.41 analyzes public landing page structure deterministically and converts to PUBLIC_OBSERVATION finding", () => {
    const analysis = analyzeLandingPageStructure({
      snapshotId: "snap-1",
      url: "https://rival.example/demo",
      observedAt: "2026-12-20T08:00:00Z",
      html: competitorHtmlV1,
    });
    expect(analysis.headings.hasSingleH1).toBe(true);
    expect(analysis.headings.h1).toEqual(["Grow sales faster"]);
    expect(analysis.forms).toMatchObject({ formCount: 1, inputCount: 1, hasEmailField: true });
    expect(analysis.links).toEqual({ internalCount: 1, externalCount: 1 });
    expect(analysis.media).toEqual({ imageCount: 2, imagesMissingAltCount: 1 });
    expect(analysis.observedPageSections).toEqual({
      hasPricingCue: true,
      hasFaqCue: true,
      hasTestimonialOrSocialProofCue: true,
      hasSecurityOrComplianceCue: true,
    });

    const finding = landingPageAnalysisToFinding(analysis, "lp-1");
    expect(finding).toMatchObject({
      sourcePlane: "PUBLIC_COMPETITOR",
      evidenceClass: "PUBLIC_OBSERVATION",
      scope: "competitor",
    });
  });

  it("V1.42 detects CTA category and messaging theme shifts across snapshots", () => {
    expect(classifyCtaText("Start free trial")).toBe("free_trial");
    expect(classifyCtaText("Book a demo")).toBe("book_demo");
    expect(classifyCtaText("Contact sales")).toBe("contact_sales");

    const analysis = analyzeCtaAndMessagingChanges(
      { snapshotId: "v1", url: "https://rival.example/demo", observedAt: "2026-12-01T08:00:00Z", html: competitorHtmlV1 },
      { snapshotId: "v2", url: "https://rival.example/demo", observedAt: "2026-12-20T08:00:00Z", html: competitorHtmlV2 },
    );
    expect(analysis.changeStatus).toBe("MEANINGFUL_CHANGE");
    expect(analysis.headlineChanged).toBe(true);
    expect(analysis.ctaCategoriesAdded).toEqual(expect.arrayContaining(["book_demo", "contact_sales"]));
    expect(analysis.ctaCategoriesRemoved).toEqual(expect.arrayContaining(["free_trial", "pricing_quote"]));
    expect(analysis.themesAdded).toEqual(expect.arrayContaining(["ai_automation", "enterprise"]));
    expect(analysis.themesRemoved).toEqual(expect.arrayContaining(["self_serve"]));
  });

  it("V1.43 passively observes public tracking markup without claiming private account access", () => {
    const tracking = observePublicTrackingTechnologies({
      snapshotId: "trk-1",
      url: "https://rival.example/demo",
      observedAt: "2026-12-20T08:00:00Z",
      html: competitorHtmlV1,
    });
    expect(tracking.hasGoogleMarketingStack).toBe(true);
    expect(tracking.hasObservedConsentSignal).toBe(true);
    expect(tracking.detectedTechnologies.map(t => t.vendor)).toEqual([
      "google_analytics_4",
      "google_consent_mode",
      "google_tag_manager",
    ]);
    expect(tracking.detectedTechnologies.find(t => t.vendor === "google_tag_manager")?.identifiers).toEqual(["GTM-AB12CD"]);
    expect(tracking.limitations.some(l => l.includes("No access to competitor private"))).toBe(true);

    const finding = trackingObservationToFinding(tracking, "trk-f1");
    expect(finding.evidenceClass).toBe("PUBLIC_OBSERVATION");
  });

  it("V1.44 compares search intent and content structure gaps cleanly", () => {
    const cust = analyzeLandingPageStructure({
      snapshotId: "c1",
      url: "https://customer.example/crm",
      observedAt: "2026-12-20T08:00:00Z",
      html: customerHtml,
    });
    const comp = analyzeLandingPageStructure({
      snapshotId: "r1",
      url: "https://rival.example/demo",
      observedAt: "2026-12-20T08:00:00Z",
      html: competitorHtmlV1,
    });
    const comparison = compareIntentAndContentStructure({
      intent: "b2b crm demo",
      market: "US",
      device: "desktop",
      customerPage: cust,
      competitorPages: [comp],
    });
    expect(comparison.sharedHeadingTopics).toContain("crm");
    expect(comparison.competitorOnlyTopics).toEqual(expect.arrayContaining(["pricing", "sales"]));
    expect(comparison.structuralGaps.map(g => g.dimension)).toEqual(
      expect.arrayContaining(["pricing_cue", "faq_cue", "social_proof_cue", "lead_form", "meta_description"]),
    );
  });

  it("V1.45 prioritizes opportunities deterministically with evidence-linked explanations", () => {
    const compDims = {
      intent: "demo",
      market: "US",
      device: "all" as const,
      dateRange: { start: "2026-12-01", end: "2026-12-20" },
      measurement: "page presence",
    };
    const findings: EvidenceFinding[] = [
      {
        id: "cust-fresh",
        category: "landing-page",
        comparison: compDims,
        claim: "Customer demo page present",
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
        id: "comp-fresh",
        category: "landing-page",
        comparison: compDims,
        claim: "Competitor demo page present",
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
        id: "cust-stale",
        category: "tracking",
        comparison: { ...compDims, intent: "checkout" },
        claim: "Old customer tracking snapshot",
        sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
        evidenceClass: "VERIFIED",
        sourceName: "GTM",
        observedAt: "2026-10-01T10:00:00Z",
        scope: "customer",
        confidence: "high",
        limitations: [],
        provenance: { sourceRecordId: "gtm-1", sourceType: "gtm", collectedAt: "2026-10-01T10:05:00Z", coverageStatus: "complete", measurementDefinition: "page presence" },
      },
      {
        id: "comp-stale",
        category: "tracking",
        comparison: { ...compDims, intent: "checkout" },
        claim: "Old competitor tracking cue",
        sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION",
        sourceName: "Website",
        sourceUrl: "https://rival.example/checkout",
        observedAt: "2026-10-01T10:00:00Z",
        scope: "competitor",
        confidence: "medium",
        limitations: [],
        provenance: { sourceRecordId: "p2", sourceType: "public_page", collectedAt: "2026-10-01T10:05:00Z", coverageStatus: "complete", measurementDefinition: "page presence" },
      },
    ];

    const opportunities = buildOpportunityMatrix(findings);
    const prioritized = prioritizeOpportunitiesWithEvidence(opportunities, findings, {
      referenceTime: "2026-12-20T12:00:00Z",
      contextByTitle: {
        "Review opportunity: landing-page (demo; US; all)": { effortTier: "low", customerAlignmentScore: 0.9 },
      },
    });
    expect(prioritized).toHaveLength(2);
    expect(prioritized[0].opportunity.title).toContain("landing-page");
    expect(prioritized[0].priorityScore).toBeGreaterThan(prioritized[1].priorityScore);
    expect(prioritized[0].explanation).toContain("cust-fresh");
    expect(prioritized[1].calibratedConfidence).toBe("low");
  });
});
