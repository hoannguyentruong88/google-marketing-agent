import type { EvidenceClass, EvidenceFinding, SourcePlane } from "./types.js";
export function createFinding<T>(input: {
  id: string; category: string; claim: string; value?: T; sourcePlane: SourcePlane;
  evidenceClass: EvidenceClass; sourceName: string; sourceUrl?: string; observedAt?: Date;
  scope: "competitor" | "customer" | "market"; confidence: "high" | "medium" | "low"; limitations?: string[];
}): EvidenceFinding<T> {
  if (input.evidenceClass === "THIRD_PARTY_ESTIMATE" && input.sourcePlane !== "THIRD_PARTY_PROVIDER") throw new Error("Third-party estimates must use THIRD_PARTY_PROVIDER source plane");
  if (input.scope === "competitor" && input.sourcePlane === "CUSTOMER_GOOGLE_ACCOUNT") throw new Error("Customer Google account data cannot be represented as competitor-scoped evidence");
  if (input.scope === "customer" && input.sourcePlane === "PUBLIC_COMPETITOR") throw new Error("Public competitor observations cannot be represented as customer-scoped evidence");
  if (input.sourceUrl) {
    const url = new URL(input.sourceUrl);
    if (!["http:","https:"].includes(url.protocol)) throw new Error("Evidence source URLs must use HTTP(S)");
  }
  return { ...input, observedAt: (input.observedAt ?? new Date()).toISOString(), limitations: input.limitations ?? [] };
}
export function assertNoUnsupportedCompetitorKpiClaim(claim: string): void {
  if (/\\b(spend|budget|cpa|roas|revenue|conversion rate|bid strategy)\\b/i.test(claim)) throw new Error("Do not assert competitor financial/performance KPIs from public signals; use UNKNOWN or a clearly labelled third-party estimate with source evidence.");
}