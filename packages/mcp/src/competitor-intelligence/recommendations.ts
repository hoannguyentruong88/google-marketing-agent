import type { Confidence } from "./types.js";
import { assertNoUnsupportedCompetitorKpiClaim } from "./evidence.js";
import type { PrioritizedOpportunity, PriorityTier } from "./opportunity-prioritization.js";
import type { GoogleAdsLandingAlignmentReport } from "./google-ads-alignment.js";
import type { Ga4MeasurementGapReport } from "./ga4-measurement-gaps.js";
import type { GtmImplementationObservationReport } from "./gtm-observations.js";
import type { GscOpportunitiesReport } from "./gsc-opportunities.js";

export type RecommendationChannel =
  | "google_ads"
  | "ga4"
  | "gtm"
  | "gsc"
  | "landing_page"
  | "cross_channel";

export type RecommendationClassification = "VERIFIED_ACTION" | "HYPOTHESIS_EXPERIMENT";

export interface ExplainableRecommendation {
  id: string;
  channel: RecommendationChannel;
  priorityTier: PriorityTier;
  classification: RecommendationClassification;
  title: string;
  action: string;
  rationale: string;
  evidenceIds: string[];
  sourceReferences: string[];
  confidence: Confidence;
  validationStep: string;
  limitations: string[];
}

export interface GenerateRecommendationsInput {
  prioritizedOpportunities?: PrioritizedOpportunity[];
  googleAdsAlignments?: GoogleAdsLandingAlignmentReport[];
  ga4GapReports?: Ga4MeasurementGapReport[];
  gtmReports?: GtmImplementationObservationReport[];
  gscReports?: GscOpportunitiesReport[];
}

const PRIORITY_RANK: Record<PriorityTier, number> = { P1: 0, P2: 1, P3: 2 };

/**
 * Generates deterministic, evidence-linked, explainable marketing recommendations while strictly
 * separating verified customer configuration fixes from competitive hypothesis experiments.
 */
export function generateExplainableRecommendations(
  input: GenerateRecommendationsInput,
): ExplainableRecommendation[] {
  if (!input || typeof input !== "object") {
    throw new Error("Recommendation input must be an object");
  }

  const recommendations: ExplainableRecommendation[] = [];

  for (const item of input.prioritizedOpportunities ?? []) {
    assertNoUnsupportedCompetitorKpiClaim(item.opportunity.rationale);
    assertNoUnsupportedCompetitorKpiClaim(item.opportunity.impactHypothesis);
    recommendations.push({
      id: `opp:${item.supportingEvidenceIds.join("+") || item.opportunity.title}`,
      channel: "cross_channel",
      priorityTier: item.priorityTier,
      classification: "HYPOTHESIS_EXPERIMENT",
      title: item.opportunity.title,
      action: item.opportunity.impactHypothesis,
      rationale: item.explanation,
      evidenceIds: [...item.supportingEvidenceIds],
      sourceReferences: [item.opportunity.title],
      confidence: item.calibratedConfidence,
      validationStep: item.opportunity.validationStep,
      limitations: [...item.limitations],
    });
  }

  for (const ads of input.googleAdsAlignments ?? []) {
    for (let i = 0; i < ads.recommendations.length; i++) {
      const recText = ads.recommendations[i];
      recommendations.push({
        id: `ads:${ads.campaignId}:${ads.adId}:${i + 1}`,
        channel: "google_ads",
        priorityTier: !ads.urlMatchesLandingPage || !ads.ctaCategoryAligned ? "P1" : "P2",
        classification: "VERIFIED_ACTION",
        title: `Improve ad-to-landing alignment for ad ${ads.adId}`,
        action: recText,
        rationale: `Customer ad ${ads.adId} messageMatchScore=${ads.messageMatchScore}, ctaAligned=${ads.ctaCategoryAligned}.`,
        evidenceIds: [],
        sourceReferences: [`google_ads:${ads.campaignId}/${ads.adGroupId}/${ads.adId}`, ads.landingPageUrl],
        confidence: "high",
        validationStep: "Test updated landing-page headline or ad copy in a controlled customer Ads experiment.",
        limitations: [...ads.limitations],
      });
    }
  }

  for (const ga4 of input.ga4GapReports ?? []) {
    for (const gap of ga4.gaps) {
      recommendations.push({
        id: `ga4:${ga4.propertyId}:${gap.code}`,
        channel: "ga4",
        priorityTier: gap.severity === "high" ? "P1" : gap.severity === "medium" ? "P2" : "P3",
        classification: "VERIFIED_ACTION",
        title: `Resolve GA4 measurement gap: ${gap.code}`,
        action: gap.description,
        rationale: `Detected from authorized customer GA4 property ${ga4.propertyId} and customer landing page ${ga4.customerLandingPageUrl}.`,
        evidenceIds: [],
        sourceReferences: [`ga4:${ga4.propertyId}`, ga4.customerLandingPageUrl],
        confidence: "high",
        validationStep: gap.validationStep,
        limitations: [...ga4.limitations],
      });
    }
  }

  for (const gtm of input.gtmReports ?? []) {
    for (const finding of gtm.findings) {
      if (finding.scope !== "customer") continue;
      recommendations.push({
        id: `gtm:${gtm.customerContainerId}:${finding.code}`,
        channel: "gtm",
        priorityTier: finding.severity === "high" ? "P1" : "P2",
        classification: "VERIFIED_ACTION",
        title: `Resolve GTM container finding: ${finding.code}`,
        action: finding.observation,
        rationale: `Detected in authorized customer GTM container ${gtm.customerContainerId}.`,
        evidenceIds: [],
        sourceReferences: [`gtm:${gtm.customerContainerId}`],
        confidence: "high",
        validationStep: finding.validationStep,
        limitations: [...gtm.limitations],
      });
    }
  }

  for (const gsc of input.gscReports ?? []) {
    for (const opp of gsc.opportunities) {
      recommendations.push({
        id: `gsc:${opp.type}:${opp.query}`,
        channel: "gsc",
        priorityTier: opp.impressions >= 1000 ? "P1" : "P2",
        classification: opp.type === "CONTENT_STRUCTURE_GAP" ? "HYPOTHESIS_EXPERIMENT" : "VERIFIED_ACTION",
        title: `GSC ${opp.type}: "${opp.query}"`,
        action: opp.rationale,
        rationale: opp.competitorPublicCues.length > 0
          ? `${opp.rationale} Public competitor cues: ${opp.competitorPublicCues.join(" ")}`
          : opp.rationale,
        evidenceIds: [],
        sourceReferences: [`gsc:${gsc.dateRange.start}..${gsc.dateRange.end}`, opp.customerPage],
        confidence: opp.type === "CONTENT_STRUCTURE_GAP" ? "medium" : "high",
        validationStep: opp.validationStep,
        limitations: [...gsc.limitations],
      });
    }
  }

  return recommendations.sort((a, b) =>
    PRIORITY_RANK[a.priorityTier] - PRIORITY_RANK[b.priorityTier] ||
    a.channel.localeCompare(b.channel) ||
    a.id.localeCompare(b.id),
  );
}
