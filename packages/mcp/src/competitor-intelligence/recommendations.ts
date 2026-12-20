import type { Confidence, EvidenceFinding } from "./types.js";
import { assertNoUnsupportedCompetitorKpiClaim } from "./evidence.js";
import { calibrateEvidenceConfidence } from "./confidence-calibration.js";
import type { FreshnessPolicyMap } from "./evidence-freshness.js";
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
  googleAdsAlignments?: Array<GoogleAdsLandingAlignmentReport & { evidenceIds?: string[] }>;
  ga4GapReports?: Array<Ga4MeasurementGapReport & { evidenceIds?: string[] }>;
  gtmReports?: Array<GtmImplementationObservationReport & { evidenceIds?: string[] }>;
  gscReports?: Array<GscOpportunitiesReport & { evidenceIds?: string[] }>;
  /** Evidence records and reference time used to verify and calibrate channel recommendations. */
  findings?: EvidenceFinding[];
  referenceTime?: string;
  freshnessPolicies?: Partial<FreshnessPolicyMap>;
}

const PRIORITY_RANK: Record<PriorityTier, number> = { P1: 0, P2: 1, P3: 2 };

function evaluateChannelEvidence(
  candidateEvidenceIds: string[] | undefined,
  findingById: Map<string, EvidenceFinding>,
  referenceTime: string | undefined,
  freshnessPolicies: Partial<FreshnessPolicyMap> | undefined,
  baseLimitations: string[],
  allowVerified: boolean,
): {
  evidenceIds: string[];
  classification: RecommendationClassification;
  confidence: Confidence;
  limitations: string[];
} {
  const uniqueIds = [...new Set((candidateEvidenceIds ?? []).filter(id => typeof id === "string" && id.trim().length > 0))]
    .sort((a, b) => a.localeCompare(b));
  const resolved = uniqueIds.map(id => findingById.get(id)).filter((f): f is EvidenceFinding => f !== undefined);
  const missingCount = uniqueIds.length - resolved.length;
  const hasVerifiedCustomerFinding = resolved.some(
    f => f.evidenceClass === "VERIFIED" && f.sourcePlane === "CUSTOMER_GOOGLE_ACCOUNT",
  );

  if (uniqueIds.length === 0 || resolved.length === 0 || !hasVerifiedCustomerFinding || !referenceTime) {
    const extraNote = uniqueIds.length === 0
      ? "No traceable EvidenceFinding IDs were linked to this channel observation; downgraded to HYPOTHESIS_EXPERIMENT and capped at low confidence."
      : !hasVerifiedCustomerFinding
        ? "Linked evidence does not include a VERIFIED customer Google account finding; downgraded to HYPOTHESIS_EXPERIMENT and capped at low confidence."
        : "Calibration referenceTime was not supplied; downgraded to HYPOTHESIS_EXPERIMENT and capped at low confidence.";
    return {
      evidenceIds: uniqueIds,
      classification: "HYPOTHESIS_EXPERIMENT",
      confidence: "low",
      limitations: [...new Set([...baseLimitations, extraNote])],
    };
  }

  const calibration = calibrateEvidenceConfidence(resolved, {
    referenceTime,
    freshnessPolicies,
  });
  const confidence: Confidence = missingCount > 0 ? "low" : calibration.calibratedConfidence;
  const classification: RecommendationClassification =
    allowVerified && missingCount === 0 && hasVerifiedCustomerFinding
      ? "VERIFIED_ACTION"
      : "HYPOTHESIS_EXPERIMENT";

  return {
    evidenceIds: uniqueIds,
    classification,
    confidence,
    limitations: [
      ...new Set([
        ...baseLimitations,
        ...calibration.limitations,
        ...(missingCount > 0 ? [`${missingCount} referenced evidence ID(s) could not be resolved during confidence calibration`] : []),
      ]),
    ],
  };
}

/**
 * Generates deterministic, evidence-linked, explainable marketing recommendations while strictly
 * requiring traceable VERIFIED customer evidence and calibrated confidence for VERIFIED_ACTION items.
 */
export function generateExplainableRecommendations(
  input: GenerateRecommendationsInput,
): ExplainableRecommendation[] {
  if (!input || typeof input !== "object") {
    throw new Error("Recommendation input must be an object");
  }

  const findingById = new Map((input.findings ?? []).map(f => [f.id, f]));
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
    const evalState = evaluateChannelEvidence(
      ads.evidenceIds,
      findingById,
      input.referenceTime,
      input.freshnessPolicies,
      ads.limitations,
      true,
    );
    for (let i = 0; i < ads.recommendations.length; i++) {
      const recText = ads.recommendations[i];
      recommendations.push({
        id: `ads:${ads.campaignId}:${ads.adId}:${i + 1}`,
        channel: "google_ads",
        priorityTier: !ads.urlMatchesLandingPage || !ads.ctaCategoryAligned ? "P1" : "P2",
        classification: evalState.classification,
        title: `Improve ad-to-landing alignment for ad ${ads.adId}`,
        action: recText,
        rationale: `Customer ad ${ads.adId} messageMatchScore=${ads.messageMatchScore}, ctaAligned=${ads.ctaCategoryAligned}.`,
        evidenceIds: evalState.evidenceIds,
        sourceReferences: [`google_ads:${ads.campaignId}/${ads.adGroupId}/${ads.adId}`, ads.landingPageUrl],
        confidence: evalState.confidence,
        validationStep: "Test updated landing-page headline or ad copy in a controlled customer Ads experiment.",
        limitations: evalState.limitations,
      });
    }
  }

  for (const ga4 of input.ga4GapReports ?? []) {
    const evalState = evaluateChannelEvidence(
      ga4.evidenceIds,
      findingById,
      input.referenceTime,
      input.freshnessPolicies,
      ga4.limitations,
      true,
    );
    for (const gap of ga4.gaps) {
      recommendations.push({
        id: `ga4:${ga4.propertyId}:${gap.code}`,
        channel: "ga4",
        priorityTier: gap.severity === "high" ? "P1" : gap.severity === "medium" ? "P2" : "P3",
        classification: evalState.classification,
        title: `Resolve GA4 measurement gap: ${gap.code}`,
        action: gap.description,
        rationale: `Detected from authorized customer GA4 property ${ga4.propertyId} and customer landing page ${ga4.customerLandingPageUrl}.`,
        evidenceIds: evalState.evidenceIds,
        sourceReferences: [`ga4:${ga4.propertyId}`, ga4.customerLandingPageUrl],
        confidence: evalState.confidence,
        validationStep: gap.validationStep,
        limitations: evalState.limitations,
      });
    }
  }

  for (const gtm of input.gtmReports ?? []) {
    const evalState = evaluateChannelEvidence(
      gtm.evidenceIds,
      findingById,
      input.referenceTime,
      input.freshnessPolicies,
      gtm.limitations,
      true,
    );
    for (const finding of gtm.findings) {
      if (finding.scope !== "customer") continue;
      recommendations.push({
        id: `gtm:${gtm.customerContainerId}:${finding.code}`,
        channel: "gtm",
        priorityTier: finding.severity === "high" ? "P1" : "P2",
        classification: evalState.classification,
        title: `Resolve GTM container finding: ${finding.code}`,
        action: finding.observation,
        rationale: `Detected in authorized customer GTM container ${gtm.customerContainerId}.`,
        evidenceIds: evalState.evidenceIds,
        sourceReferences: [`gtm:${gtm.customerContainerId}`],
        confidence: evalState.confidence,
        validationStep: finding.validationStep,
        limitations: evalState.limitations,
      });
    }
  }

  for (const gsc of input.gscReports ?? []) {
    for (const opp of gsc.opportunities) {
      const allowVerified = opp.type !== "CONTENT_STRUCTURE_GAP";
      const evalState = evaluateChannelEvidence(
        gsc.evidenceIds,
        findingById,
        input.referenceTime,
        input.freshnessPolicies,
        gsc.limitations,
        allowVerified,
      );
      recommendations.push({
        id: `gsc:${opp.type}:${opp.query}`,
        channel: "gsc",
        priorityTier: opp.impressions >= 1000 ? "P1" : "P2",
        classification: evalState.classification,
        title: `GSC ${opp.type}: "${opp.query}"`,
        action: opp.rationale,
        rationale: opp.competitorPublicCues.length > 0
          ? `${opp.rationale} Public competitor cues: ${opp.competitorPublicCues.join(" ")}`
          : opp.rationale,
        evidenceIds: evalState.evidenceIds,
        sourceReferences: [`gsc:${gsc.dateRange.start}..${gsc.dateRange.end}`, opp.customerPage],
        confidence: evalState.confidence,
        validationStep: opp.validationStep,
        limitations: evalState.limitations,
      });
    }
  }

  return recommendations.sort((a, b) =>
    PRIORITY_RANK[a.priorityTier] - PRIORITY_RANK[b.priorityTier] ||
    a.channel.localeCompare(b.channel) ||
    a.id.localeCompare(b.id),
  );
}
