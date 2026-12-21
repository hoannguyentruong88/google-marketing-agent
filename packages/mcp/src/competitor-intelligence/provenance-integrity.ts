import type { EvidenceClass, EvidenceFinding, EvidenceProvenance, SourcePlane } from "./types.js";

export type ProvenanceValidation =
  | { status: "VALID"; normalized: EvidenceProvenance }
  | { status: "INVALID"; reason: string };

export type IsoTimestampParseResult =
  | { ok: true; epochMs: number; iso: string }
  | { ok: false; reason: string };

const ISO_8601_WITH_TZ =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/;

const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const MAX_PROVENANCE_TEXT_LENGTH = 200;

const sourcePlaneByType: Record<EvidenceProvenance["sourceType"], SourcePlane> = {
  google_ads: "CUSTOMER_GOOGLE_ACCOUNT",
  ga4: "CUSTOMER_GOOGLE_ACCOUNT",
  gsc: "CUSTOMER_GOOGLE_ACCOUNT",
  gtm: "CUSTOMER_GOOGLE_ACCOUNT",
  public_page: "PUBLIC_COMPETITOR",
  third_party: "THIRD_PARTY_PROVIDER",
  user_supplied: "USER_SUPPLIED",
};

const allowedScopesByPlane: Record<SourcePlane, ReadonlySet<EvidenceFinding["scope"]>> = {
  CUSTOMER_GOOGLE_ACCOUNT: new Set(["customer"]),
  PUBLIC_COMPETITOR: new Set(["competitor"]),
  THIRD_PARTY_PROVIDER: new Set(["competitor", "customer", "market"]),
  USER_SUPPLIED: new Set(["competitor", "customer", "market"]),
};

const allowedEvidenceClassesByPlane: Record<SourcePlane, ReadonlySet<EvidenceClass>> = {
  CUSTOMER_GOOGLE_ACCOUNT: new Set(["VERIFIED", "INFERENCE", "UNKNOWN"]),
  PUBLIC_COMPETITOR: new Set(["PUBLIC_OBSERVATION", "INFERENCE", "UNKNOWN"]),
  THIRD_PARTY_PROVIDER: new Set(["THIRD_PARTY_ESTIMATE", "INFERENCE", "UNKNOWN"]),
  USER_SUPPLIED: new Set(["PUBLIC_OBSERVATION", "INFERENCE", "UNKNOWN"]),
};

const VALID_COVERAGE_STATUSES = new Set<EvidenceProvenance["coverageStatus"]>([
  "complete",
  "partial",
  "unknown",
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function normalizeLabel(value: string): string {
  return value.trim().toLowerCase().replace(/\s+/g, " ");
}

/**
 * Strictly parses an ISO 8601 / RFC 3339 timestamp with a required explicit timezone (`Z` or `±HH:MM`).
 * Rejects missing timezones, date-only strings, non-ISO formats, and impossible calendar dates (e.g. Feb 30).
 */
export function parseStrictIsoTimestamp(value: unknown): IsoTimestampParseResult {
  if (typeof value !== "string") {
    return { ok: false, reason: "Timestamp must be an ISO 8601 string with explicit timezone" };
  }
  const match = ISO_8601_WITH_TZ.exec(value);
  if (!match) {
    return { ok: false, reason: "Timestamp must be strict ISO 8601 with explicit timezone (Z or ±HH:MM)" };
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const fractional = match[7] ?? "";
  const tz = match[8];
  const tzSign = match[9];
  const tzHour = match[10] !== undefined ? Number(match[10]) : 0;
  const tzMinute = match[11] !== undefined ? Number(match[11]) : 0;

  if (month < 1 || month > 12 || day < 1 || day > 31) {
    return { ok: false, reason: "Timestamp calendar date is out of range" };
  }
  if (hour > 23 || minute > 59 || second > 59) {
    return { ok: false, reason: "Timestamp clock component is out of range" };
  }
  if (tz !== "Z" && (tzHour > 23 || tzMinute > 59)) {
    return { ok: false, reason: "Timestamp timezone offset is out of range" };
  }

  // Verify exact calendar date to prevent JS Date rollover (e.g., 2026-02-29 -> 2026-03-01).
  const dateCheck = new Date(Date.UTC(year, month - 1, day));
  if (
    dateCheck.getUTCFullYear() !== year ||
    dateCheck.getUTCMonth() !== month - 1 ||
    dateCheck.getUTCDate() !== day
  ) {
    return { ok: false, reason: "Timestamp calendar date does not exist" };
  }

  const ms = fractional ? Number(fractional.slice(0, 3).padEnd(3, "0")) : 0;
  const offsetSign = tz === "Z" ? 0 : tzSign === "+" ? 1 : -1;
  const offsetMs = offsetSign * (tzHour * 60 + tzMinute) * 60_000;
  const epochMs = Date.UTC(year, month - 1, day, hour, minute, second, ms) - offsetMs;
  if (!Number.isFinite(epochMs)) {
    return { ok: false, reason: "Timestamp is not representable" };
  }
  return { ok: true, epochMs, iso: new Date(epochMs).toISOString() };
}

export function isStrictIsoTimestamp(value: unknown): value is string {
  return parseStrictIsoTimestamp(value).ok;
}

/** Validate provenance metadata without upgrading the trust level of the underlying claim. */
export function validateEvidenceProvenance(finding: EvidenceFinding): ProvenanceValidation {
  if (!isPlainRecord(finding)) {
    return { status: "INVALID", reason: "Evidence finding must be a plain object" };
  }
  const provenance = finding.provenance;
  if (!isPlainRecord(provenance)) {
    return { status: "INVALID", reason: "Evidence provenance is required" };
  }
  if (typeof provenance.sourceRecordId !== "string" || !provenance.sourceRecordId.trim()) {
    return { status: "INVALID", reason: "Source record ID must be a non-empty string" };
  }
  const trimmedRecordId = provenance.sourceRecordId.trim();
  if (trimmedRecordId.length > MAX_PROVENANCE_TEXT_LENGTH || CONTROL_CHARS.test(trimmedRecordId)) {
    return { status: "INVALID", reason: "Source record ID contains invalid characters or exceeds maximum length" };
  }

  if (typeof finding.sourcePlane !== "string" || !Object.prototype.hasOwnProperty.call(allowedScopesByPlane, finding.sourcePlane)) {
    return { status: "INVALID", reason: "Unsupported evidence source plane" };
  }
  const sourcePlane = finding.sourcePlane as SourcePlane;

  if (typeof provenance.sourceType !== "string" || !Object.prototype.hasOwnProperty.call(sourcePlaneByType, provenance.sourceType)) {
    return { status: "INVALID", reason: "Unsupported provenance source type" };
  }
  const sourceType = provenance.sourceType as EvidenceProvenance["sourceType"];
  if (sourcePlane !== sourcePlaneByType[sourceType]) {
    return { status: "INVALID", reason: "Provenance sourceType conflicts with sourcePlane" };
  }

  if (typeof finding.scope !== "string" || !allowedScopesByPlane[sourcePlane].has(finding.scope as EvidenceFinding["scope"])) {
    return { status: "INVALID", reason: `Evidence scope is incompatible with source plane ${sourcePlane}` };
  }

  if (typeof finding.evidenceClass !== "string" || !allowedEvidenceClassesByPlane[sourcePlane].has(finding.evidenceClass as EvidenceClass)) {
    return { status: "INVALID", reason: `Evidence class is incompatible with source plane ${sourcePlane}` };
  }

  const parsedObservedAt = parseStrictIsoTimestamp(finding.observedAt);
  if (!parsedObservedAt.ok) {
    return { status: "INVALID", reason: `Evidence observation timestamp is invalid: ${parsedObservedAt.reason}` };
  }

  const parsedCollectedAt = parseStrictIsoTimestamp(provenance.collectedAt);
  if (!parsedCollectedAt.ok) {
    return { status: "INVALID", reason: `Provenance collection timestamp is invalid: ${parsedCollectedAt.reason}` };
  }

  if (parsedCollectedAt.epochMs < parsedObservedAt.epochMs) {
    return { status: "INVALID", reason: "Provenance collectedAt cannot be earlier than observedAt" };
  }

  if (typeof provenance.coverageStatus !== "string" || !VALID_COVERAGE_STATUSES.has(provenance.coverageStatus as EvidenceProvenance["coverageStatus"])) {
    return { status: "INVALID", reason: "Provenance coverage status is invalid" };
  }
  const coverageStatus = provenance.coverageStatus as EvidenceProvenance["coverageStatus"];

  let normalizedMeasurementDefinition: string | undefined;
  if (provenance.measurementDefinition !== undefined) {
    if (typeof provenance.measurementDefinition !== "string" || !provenance.measurementDefinition.trim()) {
      return { status: "INVALID", reason: "Measurement definition must be a non-empty string when supplied" };
    }
    const trimmedDef = provenance.measurementDefinition.trim();
    if (trimmedDef.length > MAX_PROVENANCE_TEXT_LENGTH || CONTROL_CHARS.test(trimmedDef)) {
      return { status: "INVALID", reason: "Measurement definition contains invalid characters or exceeds maximum length" };
    }
    normalizedMeasurementDefinition = trimmedDef;
    if (isPlainRecord(finding.comparison) && typeof finding.comparison.measurement === "string") {
      if (normalizeLabel(trimmedDef) !== normalizeLabel(finding.comparison.measurement)) {
        return {
          status: "INVALID",
          reason: "Measurement definition: measurementDefinition does not match comparison.measurement",
        };
      }
    }
  }

  const normalized: EvidenceProvenance = {
    sourceRecordId: trimmedRecordId,
    sourceType,
    collectedAt: parsedCollectedAt.iso,
    coverageStatus,
    ...(normalizedMeasurementDefinition !== undefined
      ? { measurementDefinition: normalizedMeasurementDefinition }
      : {}),
  };

  return { status: "VALID", normalized };
}

export function assertEvidenceProvenance(finding: EvidenceFinding): EvidenceProvenance {
  const result = validateEvidenceProvenance(finding);
  if (result.status === "INVALID") throw new Error(result.reason);
  return result.normalized;
}

/**
 * Returns a non-mutating copy of the finding with normalized provenance and UTC observedAt when provenance is supplied.
 * Preserves backward compatibility for legacy findings without provenance.
 */
export function normalizeFindingProvenance<T>(finding: EvidenceFinding<T>): EvidenceFinding<T> {
  if (!isPlainRecord(finding)) {
    throw new Error("Evidence finding must be a plain object");
  }
  if (finding.provenance === undefined) {
    return { ...finding, limitations: Array.isArray(finding.limitations) ? [...finding.limitations] : [] };
  }
  const normalizedProvenance = assertEvidenceProvenance(finding);
  const parsedObservedAt = parseStrictIsoTimestamp(finding.observedAt);
  if (!parsedObservedAt.ok) {
    throw new Error(`Evidence observation timestamp is invalid: ${parsedObservedAt.reason}`);
  }
  return {
    ...finding,
    observedAt: parsedObservedAt.iso,
    provenance: normalizedProvenance,
    limitations: Array.isArray(finding.limitations) ? [...finding.limitations] : [],
  };
}
