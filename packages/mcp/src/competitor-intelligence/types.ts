export type EvidenceClass = "VERIFIED" | "PUBLIC_OBSERVATION" | "THIRD_PARTY_ESTIMATE" | "INFERENCE" | "UNKNOWN";
export type SourcePlane = "PUBLIC_COMPETITOR" | "CUSTOMER_GOOGLE_ACCOUNT" | "THIRD_PARTY_PROVIDER" | "USER_SUPPLIED";
export type Confidence = "high" | "medium" | "low";
export interface ComparisonDimensions {
  intent: string; market: string; device: "desktop" | "mobile" | "tablet" | "all";
  dateRange: { start: string; end: string }; measurement: string;
}
export interface EvidenceProvenance {
  sourceRecordId: string;
  sourceType: "google_ads" | "ga4" | "gsc" | "gtm" | "public_page" | "third_party" | "user_supplied";
  collectedAt: string;
  coverageStatus: "complete" | "partial" | "unknown";
  measurementDefinition?: string;
}
export interface EvidenceFinding<T = unknown> {
  id: string; category: string; claim: string; comparison?: ComparisonDimensions; value?: T; sourcePlane: SourcePlane;
  evidenceClass: EvidenceClass; sourceName: string; sourceUrl?: string; observedAt: string; provenance?: EvidenceProvenance;
  scope: "competitor" | "customer" | "market"; confidence: Confidence; limitations: string[];
}
export interface CompetitorInput { domain: string; label?: string; landingPages?: string[] }
export interface ResearchRun {
  id: string; createdAt: string; competitors: CompetitorInput[]; findings: EvidenceFinding[];
  warnings: string[]; unavailableSources: Array<{ source: string; reason: string }>;
}
export interface Opportunity {
  title: string; rationale: string; evidenceIds: string[]; impactHypothesis: string;
  validationStep: string; confidence: Confidence;
}