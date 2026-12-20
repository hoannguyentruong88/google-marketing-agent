import { createHash } from "node:crypto";
import type { EvidenceFinding } from "./types.js";

// Canonical JSON follows JSON's treatment of undefined object fields and array slots,
// while rejecting values that JSON cannot represent deterministically.
function canonicalize(value: unknown, ancestors = new WeakSet<object>()): string {
  if (value === null) return "null";
  if (typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") return Number.isFinite(value) ? (Object.is(value, -0) ? "0" : String(value)) : "null";
  if (value === undefined) return "null";
  if (typeof value !== "object") {
    throw new TypeError("Evidence records must contain only JSON-compatible values");
  }
  if (ancestors.has(value)) throw new TypeError("Evidence records must not contain circular references");
  ancestors.add(value);
  try {
    if (Array.isArray(value)) return "[" + value.map(item => canonicalize(item, ancestors)).join(",") + "]";
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError("Evidence records must contain only plain JSON objects");
    }
    const record = value as Record<string, unknown>;
    return "{" + Object.keys(record).filter(key => record[key] !== undefined).sort()
      .map(key => JSON.stringify(key) + ":" + canonicalize(record[key], ancestors)).join(",") + "}";
  } finally {
    ancestors.delete(value);
  }
}

export function computeEvidenceRecordSha256(finding: EvidenceFinding): string {
  const payload = "competitor-evidence-record-v1\n" + canonicalize(finding);
  return createHash("sha256").update(payload, "utf8").digest("hex");
}

export function computeEvidenceSetSha256(findings: EvidenceFinding[]): string {
  const recordDigests = findings.map(computeEvidenceRecordSha256);
  const payload = "competitor-evidence-set-v1\\n" + JSON.stringify(recordDigests);
  return createHash("sha256").update(payload, "utf8").digest("hex");
}

export type EvidenceIntegrityVerification =
  | { status: "MATCH"; actualDigest: string }
  | { status: "MISMATCH"; actualDigest: string }
  | { status: "INVALID_INPUT"; reason: string };

function isSha256Digest(value: unknown): value is string {
  return typeof value === "string" && /^[a-fA-F0-9]{64}$/.test(value);
}

/** Verifies a record against a previously trusted SHA-256 digest. */
export function verifyEvidenceRecordSha256(
  finding: EvidenceFinding,
  expectedDigest: string,
): EvidenceIntegrityVerification {
  if (!isSha256Digest(expectedDigest)) {
    return { status: "INVALID_INPUT", reason: "Expected digest must be a 64-character hexadecimal SHA-256 value" };
  }
  try {
    const actualDigest = computeEvidenceRecordSha256(finding);
    return actualDigest === expectedDigest.toLowerCase()
      ? { status: "MATCH", actualDigest }
      : { status: "MISMATCH", actualDigest };
  } catch (error) {
    return { status: "INVALID_INPUT", reason: error instanceof Error ? error.message : "Evidence record is invalid" };
  }
}

/** Verifies an ordered evidence set against a previously trusted SHA-256 digest. */
export function verifyEvidenceSetSha256(
  findings: EvidenceFinding[],
  expectedDigest: string,
): EvidenceIntegrityVerification {
  if (!isSha256Digest(expectedDigest)) {
    return { status: "INVALID_INPUT", reason: "Expected digest must be a 64-character hexadecimal SHA-256 value" };
  }
  try {
    const actualDigest = computeEvidenceSetSha256(findings);
    return actualDigest === expectedDigest.toLowerCase()
      ? { status: "MATCH", actualDigest }
      : { status: "MISMATCH", actualDigest };
  } catch (error) {
    return { status: "INVALID_INPUT", reason: error instanceof Error ? error.message : "Evidence set is invalid" };
  }
}
