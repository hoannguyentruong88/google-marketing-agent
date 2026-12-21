import type { ComparisonDimensions, EvidenceClass, EvidenceFinding, EvidenceProvenance, SourcePlane } from "./types.js";
import { assertEvidenceProvenance } from "./provenance-integrity.js";
import { normalizePublicHttpUrl } from "./url-safety.js";

const INVISIBLE_UNICODE = /[\u200b-\u200f\u202a-\u202e\u2060\ufeff]/g;
const UNSUPPORTED_PUBLIC_KPI = /\b(spend|ad[- ]?spend|budget|cpa|cac|cpc|cpm|roas|roi|acos|mer|ltv|revenue|conversion rate|cvr|bid strategy|bidding strategy)\b/i;

export const ALLOWED_SCOPES_BY_PLANE: Readonly<Record<SourcePlane, ReadonlySet<EvidenceFinding["scope"]>>> = {
  CUSTOMER_GOOGLE_ACCOUNT: new Set(["customer"]),
  PUBLIC_COMPETITOR: new Set(["competitor"]),
  THIRD_PARTY_PROVIDER: new Set(["competitor", "customer", "market"]),
  USER_SUPPLIED: new Set(["competitor", "customer", "market"]),
};

export const ALLOWED_EVIDENCE_CLASSES_BY_PLANE: Readonly<Record<SourcePlane, ReadonlySet<EvidenceClass>>> = {
  CUSTOMER_GOOGLE_ACCOUNT: new Set(["VERIFIED", "INFERENCE", "UNKNOWN"]),
  PUBLIC_COMPETITOR: new Set(["PUBLIC_OBSERVATION", "INFERENCE", "UNKNOWN"]),
  THIRD_PARTY_PROVIDER: new Set(["THIRD_PARTY_ESTIMATE", "INFERENCE", "UNKNOWN"]),
  USER_SUPPLIED: new Set(["PUBLIC_OBSERVATION", "INFERENCE", "UNKNOWN"]),
};

function sanitizeClaimForPolicyCheck(claim: string): string {
  return String(claim ?? "").replace(INVISIBLE_UNICODE, "");
}

export function assertEvidencePolicy(input: {
  sourcePlane: SourcePlane;
  evidenceClass: EvidenceClass;
  scope: "competitor" | "customer" | "market";
  claim: string;
}): void {
  if (!input || typeof input !== "object") {
    throw new Error("Evidence input must be an object");
  }
  if (!Object.prototype.hasOwnProperty.call(ALLOWED_SCOPES_BY_PLANE, input.sourcePlane)) {
    throw new Error("Unsupported evidence source plane");
  }
  if (input.evidenceClass === "THIRD_PARTY_ESTIMATE" && input.sourcePlane !== "THIRD_PARTY_PROVIDER") {
    throw new Error("Third-party estimates must use THIRD_PARTY_PROVIDER source plane");
  }
  if (input.sourcePlane === "CUSTOMER_GOOGLE_ACCOUNT" && input.scope !== "customer") {
    throw new Error("Customer Google account evidence must use customer scope");
  }
  if (input.sourcePlane === "PUBLIC_COMPETITOR" && input.scope !== "competitor") {
    throw new Error("Public competitor evidence must use competitor scope");
  }
  if (!ALLOWED_SCOPES_BY_PLANE[input.sourcePlane].has(input.scope)) {
    throw new Error(`Evidence scope is incompatible with source plane ${input.sourcePlane}`);
  }
  if (!ALLOWED_EVIDENCE_CLASSES_BY_PLANE[input.sourcePlane].has(input.evidenceClass)) {
    throw new Error(`Evidence class ${input.evidenceClass} is incompatible with source plane ${input.sourcePlane}`);
  }
  const normalizedClaim = sanitizeClaimForPolicyCheck(input.claim);
  if (
    (input.sourcePlane === "PUBLIC_COMPETITOR" || (input.sourcePlane === "USER_SUPPLIED" && input.scope === "competitor")) &&
    UNSUPPORTED_PUBLIC_KPI.test(normalizedClaim)
  ) {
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
  if (UNSUPPORTED_PUBLIC_KPI.test(sanitizeClaimForPolicyCheck(claim))) {
    throw new Error("Do not assert competitor financial/performance KPIs from public signals; use UNKNOWN or a clearly labelled third-party estimate with source evidence.");
  }
}
