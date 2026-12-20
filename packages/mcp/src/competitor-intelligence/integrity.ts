import { createHash, createPrivateKey, createPublicKey, sign, verify as verifySignature } from "node:crypto";
import type { EvidenceFinding } from "./types.js";

// Canonical JSON follows JSON's treatment of undefined object fields and array slots,
// while rejecting values that JSON cannot represent deterministically.
export function canonicalizeJson(value: unknown, ancestors = new WeakSet<object>()): string {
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
    if (Array.isArray(value)) return "[" + value.map(item => canonicalizeJson(item, ancestors)).join(",") + "]";
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError("Evidence records must contain only plain JSON objects");
    }
    const record = value as Record<string, unknown>;
    return "{" + Object.keys(record).filter(key => record[key] !== undefined).sort()
      .map(key => JSON.stringify(key) + ":" + canonicalizeJson(record[key], ancestors)).join(",") + "}";
  } finally {
    ancestors.delete(value);
  }
}

export function computeEvidenceRecordSha256(finding: EvidenceFinding): string {
  const payload = "competitor-evidence-record-v1\n" + canonicalizeJson(finding);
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


export interface SignedEvidenceManifest {
  version: "competitor-evidence-manifest-v1";
  algorithm: "Ed25519";
  keyId: string;
  evidenceCount: number;
  evidenceSetSha256: string;
  signature: string;
}

export type SignedManifestVerification =
  | { status: "VERIFIED"; keyId: string; evidenceSetSha256: string; evidenceCount: number }
  | { status: "INVALID_INPUT"; reason: string }
  | { status: "SIGNATURE_MISMATCH"; keyId: string };

function manifestPayload(manifest: Omit<SignedEvidenceManifest, "signature">): string {
  return [
    manifest.version,
    manifest.algorithm,
    manifest.keyId,
    String(manifest.evidenceCount),
    manifest.evidenceSetSha256,
  ].join("\\n");
}

/**
 * Signs the evidence-set digest with an Ed25519 private key.
 * Keep the private key outside evidence records and reports.
 */
const UNSAFE_KEY_ID_CHARS = /[\r\n\u0000-\u001f\u007f]|\\n/;

export function createSignedEvidenceManifest(
  findings: EvidenceFinding[],
  keyId: string,
  privateKeyPem: string,
): SignedEvidenceManifest {
  if (typeof keyId !== "string" || keyId.trim().length === 0 || UNSAFE_KEY_ID_CHARS.test(keyId)) {
    throw new TypeError("keyId must be a non-empty string without control or delimiter characters");
  }
  if (typeof privateKeyPem !== "string" || privateKeyPem.trim().length === 0) {
    throw new TypeError("A PEM-encoded Ed25519 private key is required");
  }
  const privateKey = createPrivateKey(privateKeyPem);
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Signing private key must use Ed25519");
  }
  const evidenceSetSha256 = computeEvidenceSetSha256(findings);
  const unsigned: Omit<SignedEvidenceManifest, "signature"> = {
    version: "competitor-evidence-manifest-v1",
    algorithm: "Ed25519",
    keyId,
    evidenceCount: findings.length,
    evidenceSetSha256,
  };
  const signature = sign(null, Buffer.from(manifestPayload(unsigned), "utf8"), privateKey).toString("base64");
  return { ...unsigned, signature };
}

/**
 * Verifies a manifest using a trusted public key supplied by the caller.
 * The expected key ID must come from the caller's trusted key registry, not the manifest itself.
 */
export function verifySignedEvidenceManifest(
  findings: EvidenceFinding[],
  manifest: SignedEvidenceManifest,
  expectedKeyId: string,
  publicKeyPem: string,
): SignedManifestVerification {
  if (!manifest || manifest.version !== "competitor-evidence-manifest-v1" ||
      manifest.algorithm !== "Ed25519" || typeof manifest.keyId !== "string" ||
      UNSAFE_KEY_ID_CHARS.test(manifest.keyId) ||
      !Number.isSafeInteger(manifest.evidenceCount) || manifest.evidenceCount < 0 ||
      !isSha256Digest(manifest.evidenceSetSha256) || typeof manifest.signature !== "string" ||
      typeof expectedKeyId !== "string" || expectedKeyId.length === 0 || UNSAFE_KEY_ID_CHARS.test(expectedKeyId) ||
      typeof publicKeyPem !== "string" || publicKeyPem.length === 0) {
    return { status: "INVALID_INPUT", reason: "Manifest or trusted verification key input is invalid" };
  }
  if (manifest.keyId !== expectedKeyId) {
    return { status: "INVALID_INPUT", reason: "Manifest keyId does not match the caller's trusted key ID" };
  }
  try {
    const publicKey = createPublicKey(publicKeyPem);
    if (publicKey.asymmetricKeyType !== "ed25519") {
      return { status: "INVALID_INPUT", reason: "Trusted verification public key must use Ed25519" };
    }
    const actualDigest = computeEvidenceSetSha256(findings);
    if (manifest.evidenceCount !== findings.length || manifest.evidenceSetSha256 !== actualDigest) {
      return { status: "SIGNATURE_MISMATCH", keyId: manifest.keyId };
    }
    const { signature: _signature, ...unsigned } = manifest;
    const valid = verifySignature(
      null,
      Buffer.from(manifestPayload(unsigned), "utf8"),
      publicKey,
      Buffer.from(manifest.signature, "base64"),
    );
    return valid
      ? { status: "VERIFIED", keyId: manifest.keyId, evidenceSetSha256: actualDigest, evidenceCount: findings.length }
      : { status: "SIGNATURE_MISMATCH", keyId: manifest.keyId };
  } catch {
    return { status: "INVALID_INPUT", reason: "Unable to verify manifest with the supplied public key" };
  }
}
