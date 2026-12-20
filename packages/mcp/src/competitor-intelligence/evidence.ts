import type { ComparisonDimensions, EvidenceClass, EvidenceFinding, EvidenceProvenance, SourcePlane } from "./types.js";
import { assertEvidenceProvenance } from "./provenance-integrity.js";
import { normalizePublicHttpUrl } from "./url-safety.js";

const UNSUPPORTED_PUBLIC_KPI = /\b(spend|budget|cpa|roas|revenue|conversion rate|bid strategy)\b/i;

export function assertEvidencePolicy(input: {
  sourcePlane: SourcePlane;
  evidenceClass: EvidenceClass;
  scope: "competitor" | "customer" | "market";
  claim: string;
}): void {
  if (input.evidenceClass === "THIRD_PARTY_ESTIMATE" && input.sourcePlane !== "THIRD_PARTY_PROVIDER") {
    throw new Error("Third-party estimates must use THIRD_PARTY_PROVIDER source plane");
  }
  if (input.sourcePlane === "CUSTOMER_GOOGLE_ACCOUNT" && input.scope !== "customer") {
    throw new Error("Customer Google account evidence must use customer scope");
  }
  if (input.sourcePlane === "PUBLIC_COMPETITOR" && input.scope !== "competitor") {
    throw new Error("Public competitor evidence must use competitor scope");
  }
  if (input.scope === "competitor" && input.sourcePlane === "CUSTOMER_GOOGLE_ACCOUNT") {
    throw new Error("Customer Google account data cannot be represented as competitor-scoped evidence");
  }
  if (input.scope === "customer" && input.sourcePlane === "PUBLIC_COMPETITOR") {
    throw new Error("Public competitor observations cannot be represented as customer-scoped evidence");
  }
  if (input.sourcePlane === "PUBLIC_COMPETITOR" && UNSUPPORTED_PUBLIC_KPI.test(input.claim)) {
    throw new Error("Public observations cannot substantiate competitor financial or performance KPIs");
  }
}

export function createFinding<T>(input: {
  id: string; category: string; claim: string; comparison?: ComparisonDimensions; value?: T; sourcePlane: SourcePlane;
  evidenceClass: EvidenceClass; sourceName: string; sourceUrl?: string; observedAt?: Date; provenance?: EvidenceProvenance;
  scope: "competitor" | "customer" | "market"; confidence: "high" | "medium" | "low"; limitations?: string[];
}): EvidenceFinding<T> {
  assertEvidencePolicy(input);
  if (input.sourceUrl) normalizePublicHttpUrl(input.sourceUrl);
  const observedDate = input.observedAt ?? new Date();
  if (!(observedDate instanceof Date) || Number.isNaN(observedDate.getTime())) {
    throw new Error("observedAt must be a valid Date");
  }
  const finding: EvidenceFinding<T> = {
    ...input,
    observedAt: observedDate.toISOString(),
    limitations: input.limitations ? [...input.limitations] : [],
  };
  if (input.provenance !== undefined) {
    finding.provenance = assertEvidenceProvenance(finding);
  }
  return finding;
}

export function assertNoUnsupportedCompetitorKpiClaim(claim: string): void {
  if (UNSUPPORTED_PUBLIC_KPI.test(claim)) {
    throw new Error("Do not assert competitor financial/performance KPIs from public signals; use UNKNOWN or a clearly labelled third-party estimate with source evidence.");
  }
}
