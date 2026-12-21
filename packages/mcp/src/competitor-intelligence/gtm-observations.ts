import type { PublicTrackingObservationReport } from "./tracking-observation.js";

export interface CustomerGtmContainerInput {
  containerId: string;
  hasConversionLinker: boolean;
  hasGoogleAdsConversionTag: boolean;
  hasGa4ConfigurationTag: boolean;
  hasConsentModeConfigured: boolean;
  duplicateContainerIds?: string[];
  tagCount?: number;
}

export interface GtmObservationFinding {
  code:
    | "MISSING_CONVERSION_LINKER"
    | "MISSING_CONSENT_MODE"
    | "MISSING_GA4_TAG"
    | "DUPLICATE_CONTAINERS"
    | "COMPETITOR_PUBLIC_STACK_CUE";
  scope: "customer" | "competitor";
  severity: "high" | "medium" | "info";
  observation: string;
  validationStep: string;
}

export interface GtmImplementationObservationReport {
  customerContainerId: string;
  findings: GtmObservationFinding[];
  competitorPublicVendorsObserved: string[];
  evidenceIds?: string[];
  boundaryNotice: string;
  limitations: string[];
}

const BOUNDARY_NOTICE =
  "GTM workspace and container checks inspect authorized customer GTM metadata only; competitor private GTM containers, triggers, variables, and server-side endpoints are never accessed.";

/**
 * Evaluates authorized customer GTM hygiene alongside passive public competitor tracking cues.
 */
export function analyzeGtmImplementationObservations(input: {
  customerGtm: CustomerGtmContainerInput;
  publicCompetitorTracking?: PublicTrackingObservationReport[];
  evidenceIds?: string[];
}): GtmImplementationObservationReport {
  if (!input || !input.customerGtm) {
    throw new Error("customerGtm configuration is required");
  }
  const gtm = input.customerGtm;
  if (typeof gtm.containerId !== "string" || !gtm.containerId.trim()) {
    throw new Error("Customer GTM containerId must be a non-empty string");
  }

  const findings: GtmObservationFinding[] = [];
  if (gtm.hasGoogleAdsConversionTag && !gtm.hasConversionLinker) {
    findings.push({
      code: "MISSING_CONVERSION_LINKER",
      scope: "customer",
      severity: "high",
      observation: `Customer GTM container ${gtm.containerId} fires Google Ads conversion tags without a Conversion Linker tag.`,
      validationStep: "Add an All Pages Conversion Linker tag in a GTM workspace preview and verify gclid/gbraid cookie persistence.",
    });
  }
  if ((gtm.hasGoogleAdsConversionTag || gtm.hasGa4ConfigurationTag) && !gtm.hasConsentModeConfigured) {
    findings.push({
      code: "MISSING_CONSENT_MODE",
      scope: "customer",
      severity: "medium",
      observation: `Customer GTM container ${gtm.containerId} has Google marketing tags without Consent Mode configured.`,
      validationStep: "Verify regional privacy requirements and configure Consent Mode defaults before firing advertising tags.",
    });
  }
  if (!gtm.hasGa4ConfigurationTag) {
    findings.push({
      code: "MISSING_GA4_TAG",
      scope: "customer",
      severity: "medium",
      observation: `Customer GTM container ${gtm.containerId} does not report an active GA4 configuration/Google tag.`,
      validationStep: "Confirm whether GA4 is loaded via direct gtag.js or add a GA4 Google tag in GTM.",
    });
  }
  if (Array.isArray(gtm.duplicateContainerIds) && gtm.duplicateContainerIds.length > 0) {
    findings.push({
      code: "DUPLICATE_CONTAINERS",
      scope: "customer",
      severity: "medium",
      observation: `Duplicate customer GTM container IDs observed: ${[...new Set(gtm.duplicateContainerIds)].sort().join(", ")}.`,
      validationStep: "Audit page templates to ensure each GTM container loads once and avoids double-counting events.",
    });
  }

  const competitorVendors = new Set<string>();
  for (const report of input.publicCompetitorTracking ?? []) {
    for (const tech of report.detectedTechnologies) {
      competitorVendors.add(tech.vendor);
    }
  }
  const sortedCompetitorVendors = [...competitorVendors].sort();
  if (sortedCompetitorVendors.length > 0) {
    findings.push({
      code: "COMPETITOR_PUBLIC_STACK_CUE",
      scope: "competitor",
      severity: "info",
      observation: `Passive public HTML markup on analyzed competitor pages revealed client-side cues for: ${sortedCompetitorVendors.join(", ")}.`,
      validationStep: "Treat public markup cues as directional context only; private competitor GTM configurations cannot be observed.",
    });
  }

  return {
    customerContainerId: gtm.containerId.trim(),
    findings,
    competitorPublicVendorsObserved: sortedCompetitorVendors,
    ...(input.evidenceIds ? { evidenceIds: [...new Set(input.evidenceIds.filter(id => typeof id === "string" && id.trim().length > 0))].sort() } : {}),
    boundaryNotice: BOUNDARY_NOTICE,
    limitations: [
      BOUNDARY_NOTICE,
      "Absence of client-side tags on competitor public HTML does not prove absence of server-side tagging.",
    ],
  };
}
