import { describe, expect, it } from "vitest";
import {
  analyzeCtaAndMessagingChanges,
  analyzeGa4MeasurementGaps,
  analyzeGtmImplementationObservations,
  analyzeLandingPageStructure,
  buildCompetitorSnapshotHistory,
  buildEvidenceGraph,
  buildOpportunityMatrix,
  deduplicateAndPrioritizeOpportunities,
  detectCompetitorPageChanges,
  generateExplainableRecommendations,
  scoreCompetitorChangeSignificance,
  type EvidenceFinding,
} from "../src/competitor-intelligence/index.js";

const dims = {
  intent: "demo",
  market: "US",
  device: "all" as const,
  dateRange: { start: "2026-12-01", end: "2026-12-20" },
  measurement: "clicks",
};

const sampleFindings: EvidenceFinding[] = [
  {
    id: "gsc-1",
    category: "search",
    comparison: dims,
    value: 100,
    claim: "Customer GSC clicks",
    sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
    evidenceClass: "VERIFIED",
    sourceName: "GSC",
    observedAt: "2026-12-20T10:00:00Z",
    scope: "customer",
    confidence: "high",
    limitations: [],
    provenance: { sourceRecordId: "gsc-rec-1", sourceType: "gsc", collectedAt: "2026-12-20T10:05:00Z", coverageStatus: "complete", measurementDefinition: "clicks" },
  },
  {
    id: "gsc-1-dup",
    category: "search",
    comparison: dims,
    value: 100,
    claim: "Customer GSC clicks duplicate export",
    sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
    evidenceClass: "VERIFIED",
    sourceName: "GSC",
    observedAt: "2026-12-20T10:00:00Z",
    scope: "customer",
    confidence: "high",
    limitations: [],
    provenance: { sourceRecordId: "gsc-rec-1", sourceType: "gsc", collectedAt: "2026-12-20T10:05:00Z", coverageStatus: "complete", measurementDefinition: "clicks" },
  },
  {
    id: "ads-1",
    category: "search",
    comparison: dims,
    value: 105,
    claim: "Customer Ads clicks",
    sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
    evidenceClass: "VERIFIED",
    sourceName: "Google Ads",
    observedAt: "2026-12-20T10:00:00Z",
    scope: "customer",
    confidence: "high",
    limitations: [],
    provenance: { sourceRecordId: "ads-rec-1", sourceType: "google_ads", collectedAt: "2026-12-20T10:05:00Z", coverageStatus: "complete", measurementDefinition: "clicks" },
  },
  {
    id: "comp-1",
    category: "search",
    comparison: dims,
    claim: "Competitor public page observed",
    sourcePlane: "PUBLIC_COMPETITOR",
    evidenceClass: "PUBLIC_OBSERVATION",
    sourceName: "Competitor Website",
    sourceUrl: "https://rival.example/demo",
    observedAt: "2026-12-20T10:00:00Z",
    scope: "competitor",
    confidence: "medium",
    limitations: [],
    provenance: { sourceRecordId: "pub-1", sourceType: "public_page", collectedAt: "2026-12-20T10:05:00Z", coverageStatus: "complete", measurementDefinition: "clicks" },
  },
];

const html1 = `<html><head><title>Rival CRM</title><meta name="description" content="Self-serve CRM"></head><body><h1>Start free faster</h1><a href="/trial">Start free trial</a></body></html>`;
const html1Noise = `<html><head><title>Rival CRM</title><meta name="description" content="Self-serve CRM"><script nonce="999">x=1</script></head><body><!-- build 2 --><h1>Start free faster</h1><a href="/trial?utm_source=x">Start free trial</a></body></html>`;
const html2 = `<html><head><title>Rival Enterprise AI CRM</title><meta name="description" content="Enterprise AI CRM"></head><body><h1>Enterprise AI workflow automation</h1><p>Dedicated support and enterprise security.</p><a href="/demo">Book a demo</a><a href="/sales">Contact sales</a></body></html>`;

describe("V1.51–V1.55 intelligence engine", () => {
  it("V1.51 builds a deterministic evidence graph with duplicate, corroboration, and opportunity edges", () => {
    const opportunities = buildOpportunityMatrix(sampleFindings);
    const graphA = buildEvidenceGraph(sampleFindings, opportunities);
    const graphB = buildEvidenceGraph([...sampleFindings].reverse(), opportunities);

    expect(graphA.graphSha256).toBe(graphB.graphSha256);
    expect(graphA.summary.sourceCount).toBe(3);
    expect(graphA.summary.evidenceCount).toBe(4);
    expect(graphA.summary.duplicateEdgeCount).toBe(1);
    expect(graphA.summary.corroborationEdgeCount).toBe(1);
    expect(graphA.summary.opportunityCount).toBe(1);
  });

  it("V1.52 builds an immutable chained historical snapshot ledger and rejects out-of-order entries", () => {
    const history = buildCompetitorSnapshotHistory([
      { snapshotId: "s1", url: "https://rival.example/demo", observedAt: "2026-12-01T08:00:00Z", html: html1 },
      { snapshotId: "s2", url: "https://rival.example/demo", observedAt: "2026-12-10T08:00:00Z", html: html1Noise },
      { snapshotId: "s3", url: "https://rival.example/demo", observedAt: "2026-12-20T08:00:00Z", html: html2 },
    ]);
    expect(history.entries).toHaveLength(3);
    expect(history.entries[1].predecessorChainSha256).toBe(history.entries[0].entryChainSha256);
    expect(history.entries[2].predecessorChainSha256).toBe(history.entries[1].entryChainSha256);
    expect(history.noiseOnlyCount).toBe(1);
    expect(history.meaningfulChangeCount).toBe(1);

    expect(() => buildCompetitorSnapshotHistory([
      { snapshotId: "s2", url: "https://rival.example/demo", observedAt: "2026-12-20T08:00:00Z", html: html2 },
      { snapshotId: "s1", url: "https://rival.example/demo", observedAt: "2026-12-01T08:00:00Z", html: html1 },
    ])).toThrow("precedes previous");
  });

  it("V1.53 scores change significance deterministically and assigns NONE/0 to noise-only changes", () => {
    const noiseChange = detectCompetitorPageChanges(
      { snapshotId: "s1", url: "https://rival.example/demo", observedAt: "2026-12-01T08:00:00Z", html: html1 },
      { snapshotId: "s2", url: "https://rival.example/demo", observedAt: "2026-12-10T08:00:00Z", html: html1Noise },
    );
    expect(scoreCompetitorChangeSignificance(noiseChange)).toMatchObject({
      significanceTier: "NONE",
      significanceScore: 0,
    });

    const realChange = detectCompetitorPageChanges(
      { snapshotId: "s1", url: "https://rival.example/demo", observedAt: "2026-12-01T08:00:00Z", html: html1 },
      { snapshotId: "s3", url: "https://rival.example/demo", observedAt: "2026-12-20T08:00:00Z", html: html2 },
    );
    const messaging = analyzeCtaAndMessagingChanges(
      { snapshotId: "s1", url: "https://rival.example/demo", observedAt: "2026-12-01T08:00:00Z", html: html1 },
      { snapshotId: "s3", url: "https://rival.example/demo", observedAt: "2026-12-20T08:00:00Z", html: html2 },
    );
    const sig = scoreCompetitorChangeSignificance(realChange, messaging);
    expect(sig.significanceTier).toBe("HIGH");
    expect(sig.significanceScore).toBeGreaterThanOrEqual(0.8);
  });

  it("V1.54 deduplicates overlapping opportunities conservatively before prioritization", () => {
    const opps = buildOpportunityMatrix(sampleFindings);
    const duplicateOpp = {
      ...opps[0],
      title: "Duplicate review candidate",
      evidenceIds: ["ads-1", "comp-1", "gsc-1-dup"],
      confidence: "low" as const,
    };
    const result = deduplicateAndPrioritizeOpportunities([opps[0], duplicateOpp], sampleFindings, {
      referenceTime: "2026-12-20T12:00:00Z",
    });
    expect(result.deduplicatedCount).toBe(1);
    expect(result.removedDuplicateCount).toBe(1);
    expect(result.deduplicatedOpportunities[0].canonical.confidence).toBe("low");
    expect(result.deduplicatedOpportunities[0].canonical.evidenceIds).toEqual(["ads-1", "comp-1", "gsc-1", "gsc-1-dup"]);
  });

  it("V1.55 generates explainable, evidence-linked recommendations separating verified actions from hypotheses", () => {
    const custLp = analyzeLandingPageStructure({
      snapshotId: "c1",
      url: "https://customer.example/demo",
      observedAt: "2026-12-20T08:00:00Z",
      html: `<html><body><h1>Demo</h1><form><input type="email"/><button>Book a demo</button></form></body></html>`,
    });
    const ga4Gaps = analyzeGa4MeasurementGaps({
      customerGa4: { propertyId: "properties/1", keyEvents: [], linkedGoogleAds: false },
      customerLandingPage: custLp,
      evidenceIds: ["ads-1"],
    });
    const gtmObs = analyzeGtmImplementationObservations({
      customerGtm: {
        containerId: "GTM-11111",
        hasConversionLinker: false,
        hasGoogleAdsConversionTag: true,
        hasGa4ConfigurationTag: true,
        hasConsentModeConfigured: true,
      },
      evidenceIds: ["gsc-1"],
    });
    const opps = deduplicateAndPrioritizeOpportunities(buildOpportunityMatrix(sampleFindings), sampleFindings, {
      referenceTime: "2026-12-20T12:00:00Z",
    }).prioritized;

    const recs = generateExplainableRecommendations({
      prioritizedOpportunities: opps,
      ga4GapReports: [ga4Gaps],
      gtmReports: [gtmObs],
      findings: sampleFindings,
      referenceTime: "2026-12-20T12:00:00Z",
    });
    expect(recs.some(r => r.channel === "ga4" && r.classification === "VERIFIED_ACTION" && r.priorityTier === "P1")).toBe(true);
    expect(recs.some(r => r.channel === "gtm" && r.classification === "VERIFIED_ACTION" && r.priorityTier === "P1")).toBe(true);
    expect(recs.some(r => r.channel === "cross_channel" && r.classification === "HYPOTHESIS_EXPERIMENT")).toBe(true);
  });
});
