import type { EvidenceFinding, EvidenceProvenance, SourcePlane } from "./types.js";

export type ProvenanceValidation =
  | { status: "VALID"; normalized: EvidenceProvenance }
  | { status: "INVALID"; reason: string };

const sourcePlaneByType: Record<EvidenceProvenance["sourceType"], SourcePlane> = {
  google_ads: "CUSTOMER_GOOGLE_ACCOUNT",
  ga4: "CUSTOMER_GOOGLE_ACCOUNT",
  gsc: "CUSTOMER_GOOGLE_ACCOUNT",
  gtm: "CUSTOMER_GOOGLE_ACCOUNT",
  public_page: "PUBLIC_COMPETITOR",
  third_party: "THIRD_PARTY_PROVIDER",
  user_supplied: "USER_SUPPLIED",
};

/** Validate provenance metadata without upgrading the trust level of the underlying claim. */
export function validateEvidenceProvenance(finding: EvidenceFinding): ProvenanceValidation {
  const provenance = finding?.provenance;
  if (!provenance || typeof provenance !== "object") {
    return { status: "INVALID", reason: "Evidence provenance is required" };
  }
  if (typeof provenance.sourceRecordId !== "string" || !provenance.sourceRecordId.trim()) {
    return { status: "INVALID", reason: "Source record ID must be a non-empty string" };
  }
  if (!Object.prototype.hasOwnProperty.call(sourcePlaneByType, provenance.sourceType)) {
    return { status: "INVALID", reason: "Unsupported provenance source type" };
  }
  if (finding.sourcePlane !== sourcePlaneByType[provenance.sourceType]) {
    return { status: "INVALID", reason: "Provenance source type does not match evidence source plane" };
  }
  if (typeof provenance.collectedAt !== "string" || !Number.isFinite(Date.parse(provenance.collectedAt))) {
    return { status: "INVALID", reason: "Provenance collection timestamp is invalid" };
  }
  if (!["complete", "partial", "unknown"].includes(provenance.coverageStatus)) {
    return { status: "INVALID", reason: "Provenance coverage status is invalid" };
  }
  if (provenance.measurementDefinition !== undefined &&
      (typeof provenance.measurementDefinition !== "string" || !provenance.measurementDefinition.trim())) {
    return { status: "INVALID", reason: "Measurement definition must be a non-empty string when supplied" };
  }
  return {
    status: "VALID",
    normalized: {
      ...provenance,
      sourceRecordId: provenance.sourceRecordId.trim(),
      collectedAt: new Date(provenance.collectedAt).toISOString(),
      measurementDefinition: provenance.measurementDefinition?.trim(),
    },
  };
}

export function assertEvidenceProvenance(finding: EvidenceFinding): EvidenceProvenance {
  const result = validateEvidenceProvenance(finding);
  if (result.status === "INVALID") throw new Error(result.reason);
  return result.normalized;
}
