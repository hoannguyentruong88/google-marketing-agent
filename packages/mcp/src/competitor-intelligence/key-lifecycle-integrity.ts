import { createHash, createPrivateKey, createPublicKey, sign, verify as verifySignature } from "node:crypto";
import { validateKeyLifecycleHistory, type KeyLifecycleEvent } from "./key-lifecycle.js";

export interface SignedKeyLifecycleManifest {
  version: "competitor-key-lifecycle-manifest-v1";
  algorithm: "Ed25519";
  keyId: string;
  eventCount: number;
  historySha256: string;
  signature: string;
}

export type KeyLifecycleManifestVerification =
  | { status: "VERIFIED"; keyId: string; historySha256: string; eventCount: number }
  | { status: "SIGNATURE_MISMATCH"; keyId: string }
  | { status: "INVALID_INPUT"; reason: string };

function canonicalEvents(events: KeyLifecycleEvent[]): string {
  return JSON.stringify(events.map(event => ({
    eventId: event.eventId,
    keyId: event.keyId,
    action: event.action,
    occurredAt: event.occurredAt,
    ...(event.replacementKeyId === undefined ? {} : { replacementKeyId: event.replacementKeyId }),
    ...(event.reason === undefined ? {} : { reason: event.reason }),
  })));
}

export function computeKeyLifecycleHistorySha256(events: KeyLifecycleEvent[]): string {
  const validation = validateKeyLifecycleHistory(events);
  if (validation.status !== "VALID") {
    throw new TypeError("Cannot digest invalid key lifecycle history");
  }
  return createHash("sha256")
    .update("competitor-key-lifecycle-history-v1\\n" + canonicalEvents(events), "utf8")
    .digest("hex");
}

function signedPayload(manifest: Omit<SignedKeyLifecycleManifest, "signature">): string {
  return [
    manifest.version,
    manifest.algorithm,
    manifest.keyId,
    String(manifest.eventCount),
    manifest.historySha256,
  ].join("\\n");
}

/** Signs a validated caller-supplied lifecycle history. Private keys remain caller-managed. */
export function createSignedKeyLifecycleManifest(
  events: KeyLifecycleEvent[],
  keyId: string,
  privateKeyPem: string,
): SignedKeyLifecycleManifest {
  if (typeof keyId !== "string" || keyId.trim().length === 0) {
    throw new TypeError("keyId must be a non-empty string");
  }
  if (typeof privateKeyPem !== "string" || privateKeyPem.trim().length === 0) {
    throw new TypeError("A PEM-encoded Ed25519 private key is required");
  }
  const unsigned: Omit<SignedKeyLifecycleManifest, "signature"> = {
    version: "competitor-key-lifecycle-manifest-v1",
    algorithm: "Ed25519",
    keyId,
    eventCount: events.length,
    historySha256: computeKeyLifecycleHistorySha256(events),
  };
  const signature = sign(null, Buffer.from(signedPayload(unsigned), "utf8"), createPrivateKey(privateKeyPem)).toString("base64");
  return { ...unsigned, signature };
}

/** Verifies a signed lifecycle history against a caller-trusted public key and key ID. */
export function verifySignedKeyLifecycleManifest(
  events: KeyLifecycleEvent[],
  manifest: SignedKeyLifecycleManifest,
  expectedKeyId: string,
  publicKeyPem: string,
): KeyLifecycleManifestVerification {
  if (!manifest || manifest.version !== "competitor-key-lifecycle-manifest-v1" ||
      manifest.algorithm !== "Ed25519" || typeof manifest.keyId !== "string" ||
      !Number.isSafeInteger(manifest.eventCount) || manifest.eventCount < 0 ||
      typeof manifest.historySha256 !== "string" || !/^[a-f0-9]{64}$/.test(manifest.historySha256) ||
      typeof manifest.signature !== "string" || typeof expectedKeyId !== "string" ||
      expectedKeyId.length === 0 || typeof publicKeyPem !== "string" || publicKeyPem.length === 0) {
    return { status: "INVALID_INPUT", reason: "Lifecycle manifest or trusted key input is invalid" };
  }
  if (manifest.keyId !== expectedKeyId) {
    return { status: "INVALID_INPUT", reason: "Manifest keyId does not match the caller's trusted key ID" };
  }
  try {
    const validation = validateKeyLifecycleHistory(events);
    if (validation.status !== "VALID") {
      return { status: "INVALID_INPUT", reason: "Lifecycle history is invalid" };
    }
    const actualDigest = computeKeyLifecycleHistorySha256(events);
    if (manifest.eventCount !== events.length || manifest.historySha256 !== actualDigest) {
      return { status: "SIGNATURE_MISMATCH", keyId: manifest.keyId };
    }
    const { signature: _signature, ...unsigned } = manifest;
    const valid = verifySignature(
      null,
      Buffer.from(signedPayload(unsigned), "utf8"),
      createPublicKey(publicKeyPem),
      Buffer.from(manifest.signature, "base64"),
    );
    return valid
      ? { status: "VERIFIED", keyId: manifest.keyId, historySha256: actualDigest, eventCount: events.length }
      : { status: "SIGNATURE_MISMATCH", keyId: manifest.keyId };
  } catch {
    return { status: "INVALID_INPUT", reason: "Unable to verify lifecycle manifest with supplied public key" };
  }
}
