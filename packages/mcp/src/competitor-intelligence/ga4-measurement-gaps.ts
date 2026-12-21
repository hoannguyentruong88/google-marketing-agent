import type { LandingPageStructureAnalysis } from "./landing-page-analysis.js";
import { classifyCtaText } from "./messaging-analysis.js";

export interface CustomerGa4ConfigInput {
  propertyId: string;
  keyEvents: string[];
  customDimensions?: string[];
  linkedGoogleAds?: boolean;
  linkedSearchConsole?: boolean;
  enhancedMeasurementEnabled?: boolean;
}

export interface Ga4MeasurementGap {
  code:
    | "MISSING_LEAD_KEY_EVENT"
    | "MISSING_ADS_LINK"
    | "MISSING_GSC_LINK"
    | "MISSING_CTA_CONVERSION_EVENT"
    | "ENHANCED_MEASUREMENT_DISABLED";
  severity: "high" | "medium" | "low";
  description: string;
  validationStep: string;
}

export interface Ga4MeasurementGapReport {
  propertyId: string;
  customerLandingPageUrl: string;
  gaps: Ga4MeasurementGap[];
  evidenceIds?: string[];
  boundaryNotice: string;
  limitations: string[];
}

const BOUNDARY_NOTICE =
  "GA4 measurement gap analysis inspects authorized customer GA4 property configuration only; competitor private GA4 properties, events, and conversions are never accessed.";

const LEAD_EVENT_PATTERN = /(generate_lead|lead|demo|submit|form_submit|sign_up|signup|contact|trial|purchase)/i;

/**
 * Identifies concrete measurement gaps in an authorized customer GA4 property relative to
 * observed customer landing-page conversion paths.
 */
export function analyzeGa4MeasurementGaps(input: {
  customerGa4: CustomerGa4ConfigInput;
  customerLandingPage: LandingPageStructureAnalysis;
  evidenceIds?: string[];
}): Ga4MeasurementGapReport {
  if (!input || !input.customerGa4 || !input.customerLandingPage) {
    throw new Error("Both customerGa4 and customerLandingPage are required");
  }
  const ga4 = input.customerGa4;
  if (typeof ga4.propertyId !== "string" || !ga4.propertyId.trim()) {
    throw new Error("Customer GA4 propertyId must be a non-empty string");
  }
  if (!Array.isArray(ga4.keyEvents)) {
    throw new Error("Customer GA4 keyEvents must be an array");
  }

  const normalizedKeyEvents = ga4.keyEvents.map(e => e.trim()).filter(Boolean);
  const gaps: Ga4MeasurementGap[] = [];

  if (input.customerLandingPage.forms.formCount > 0 && !normalizedKeyEvents.some(e => LEAD_EVENT_PATTERN.test(e))) {
    gaps.push({
      code: "MISSING_LEAD_KEY_EVENT",
      severity: "high",
      description: `Customer landing page (${input.customerLandingPage.normalizedUrl}) contains ${input.customerLandingPage.forms.formCount} form(s), but GA4 property ${ga4.propertyId} has no lead/form submission key event configured.`,
      validationStep: "Configure and verify a form submission or generate_lead key event in GA4 DebugView before launching paid campaigns.",
    });
  }

  const ctaCategories = new Set(input.customerLandingPage.ctaTexts.map(classifyCtaText));
  if ((ctaCategories.has("book_demo") || ctaCategories.has("free_trial") || ctaCategories.has("contact_sales")) &&
      normalizedKeyEvents.length === 0) {
    gaps.push({
      code: "MISSING_CTA_CONVERSION_EVENT",
      severity: "high",
      description: "Customer landing page includes primary conversion CTAs, but zero GA4 key events are configured.",
      validationStep: "Define primary GA4 key events aligned with the landing page's primary conversion CTA.",
    });
  }

  if (ga4.linkedGoogleAds === false) {
    gaps.push({
      code: "MISSING_ADS_LINK",
      severity: "medium",
      description: "Customer GA4 property is not linked to Google Ads; cross-channel conversion import and audience sharing are unavailable.",
      validationStep: "Review Google Ads link status in GA4 Admin before attributing paid landing-page conversions.",
    });
  }

  if (ga4.linkedSearchConsole === false) {
    gaps.push({
      code: "MISSING_GSC_LINK",
      severity: "low",
      description: "Customer GA4 property is not linked to Google Search Console; organic query-to-engagement joins are unavailable.",
      validationStep: "Link Search Console in GA4 Admin to inspect organic landing-page engagement.",
    });
  }

  if (ga4.enhancedMeasurementEnabled === false) {
    gaps.push({
      code: "ENHANCED_MEASUREMENT_DISABLED",
      severity: "low",
      description: "GA4 Enhanced Measurement is disabled; scroll, outbound clicks, and file downloads require custom tags.",
      validationStep: "Confirm whether custom GTM events replace Enhanced Measurement or enable relevant streams.",
    });
  }

  return {
    propertyId: ga4.propertyId.trim(),
    customerLandingPageUrl: input.customerLandingPage.normalizedUrl,
    gaps,
    ...(input.evidenceIds ? { evidenceIds: [...new Set(input.evidenceIds.filter(id => typeof id === "string" && id.trim().length > 0))].sort() } : {}),
    boundaryNotice: BOUNDARY_NOTICE,
    limitations: [
      BOUNDARY_NOTICE,
      "Gap detection reflects the supplied GA4 configuration snapshot and static landing-page HTML; server-side or CRM offline conversions must be verified separately.",
    ],
  };
}
