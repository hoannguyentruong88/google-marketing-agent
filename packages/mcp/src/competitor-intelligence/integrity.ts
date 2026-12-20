import { createHash } from "node:crypto";
import type { EvidenceFinding } from "./types.js";

// Versioned canonical JSON keeps the digest stable across object key insertion order.
function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalize).join(",") + "]";
  const record = value as Record<string, unknown>;
  return "{" + Object.keys(record).filter(key => record[key] !== undefined).sort()
    .map(key => JSON.stringify(key) + ":" + canonicalize(record[key])).join(",") + "}";
}

/**
 * Computes a reproducible checksum of the supplied evidence record.
 * This detects record changes; it does not authenticate the source or validate its claims.
 */
export function computeEvidenceRecordSha256(finding: EvidenceFinding): string {
  const payload = "competitor-evidence-record-v1\n" + canonicalize(finding);
  return createHash("sha256").update(payload, "utf8").digest("hex");
}
