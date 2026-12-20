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

/**
 * Computes a reproducible checksum of the supplied evidence record.
 * This detects record changes; it does not authenticate the source or validate its claims.
 */
export function computeEvidenceRecordSha256(finding: EvidenceFinding): string {
  const payload = "competitor-evidence-record-v1\n" + canonicalize(finding);
  return createHash("sha256").update(payload, "utf8").digest("hex");
}

/**
 * Computes an order-sensitive checksum for an evidence set.
 * It detects changes to membership, order, or any included record; it does not authenticate sources.
 */
export function computeEvidenceSetSha256(findings: EvidenceFinding[]): string {
  const recordDigests = findings.map(computeEvidenceRecordSha256);
  const payload = "competitor-evidence-set-v1\\n" + JSON.stringify(recordDigests);
  return createHash("sha256").update(payload, "utf8").digest("hex");
}
