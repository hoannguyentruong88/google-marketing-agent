import { createPublicKey } from "node:crypto";
import type { KeyLifecycleEvent } from "./key-lifecycle.js";
import {
  verifySignedKeyLifecycleManifest,
  type SignedKeyLifecycleManifest,
  type KeyLifecycleManifestVerification,
} from "./key-lifecycle-integrity.js";
import { parseStrictIsoTimestamp } from "./provenance-integrity.js";

export interface TrustedLifecycleVerificationKey {
  keyId: string;
  algorithm: "Ed25519";
  publicKeyPem: string;
  status: "ACTIVE" | "REVOKED";
  validFrom: string;
  validUntil: string;
  revokedAt?: string;
}

export type TrustedLifecycleRegistryVerification =
  | KeyLifecycleManifestVerification
  | { status: "KEY_NOT_FOUND"; keyId: string }
  | { status: "DUPLICATE_KEY_ID"; keyId: string }
  | { status: "KEY_REVOKED"; keyId: string }
  | { status: "KEY_NOT_YET_VALID"; keyId: string }
  | { status: "KEY_EXPIRED"; keyId: string };

/**
 * Verifies a signed lifecycle manifest only when its signing key is uniquely
 * present, active, valid at the supplied verification time, and Ed25519.
 * The registry and its trust anchor remain caller-managed.
 */
export function verifySignedKeyLifecycleManifestWithRegistry(
  events: KeyLifecycleEvent[],
  manifest: SignedKeyLifecycleManifest,
  registry: TrustedLifecycleVerificationKey[],
  now: string = new Date().toISOString(),
): TrustedLifecycleRegistryVerification {
  const parsedNow = parseStrictIsoTimestamp(now);
  if (!Array.isArray(registry) || !parsedNow.ok) {
    return { status: "INVALID_INPUT", reason: "Trusted registry or verification time is invalid" };
  }
  if (!manifest || typeof manifest.keyId !== "string" || manifest.keyId.trim().length === 0) {
    return { status: "INVALID_INPUT", reason: "Lifecycle manifest key ID is invalid" };
  }

  const matches = registry.filter(key => key && key.keyId === manifest.keyId);
  if (matches.length === 0) return { status: "KEY_NOT_FOUND", keyId: manifest.keyId };
  if (matches.length > 1) return { status: "DUPLICATE_KEY_ID", keyId: manifest.keyId };

  const key = matches[0];
  if (key.algorithm !== "Ed25519" || typeof key.publicKeyPem !== "string" ||
      key.publicKeyPem.trim().length === 0 ||
      (key.status !== "ACTIVE" && key.status !== "REVOKED")) {
    return { status: "INVALID_INPUT", reason: "Trusted lifecycle key metadata is invalid" };
  }

  const parsedValidFrom = parseStrictIsoTimestamp(key.validFrom);
  const parsedValidUntil = parseStrictIsoTimestamp(key.validUntil);
  if (!parsedValidFrom.ok || !parsedValidUntil.ok || parsedValidFrom.epochMs >= parsedValidUntil.epochMs) {
    return { status: "INVALID_INPUT", reason: "Trusted lifecycle key validity window is invalid" };
  }
  if (key.status === "REVOKED") {
    if (key.revokedAt !== undefined && !parseStrictIsoTimestamp(key.revokedAt).ok) {
      return { status: "INVALID_INPUT", reason: "Trusted lifecycle key revocation time is invalid" };
    }
    return { status: "KEY_REVOKED", keyId: key.keyId };
  }
  if (parsedNow.epochMs < parsedValidFrom.epochMs) return { status: "KEY_NOT_YET_VALID", keyId: key.keyId };
  if (parsedNow.epochMs >= parsedValidUntil.epochMs) return { status: "KEY_EXPIRED", keyId: key.keyId };

  try {
    if (createPublicKey(key.publicKeyPem).asymmetricKeyType !== "ed25519") {
      return { status: "INVALID_INPUT", reason: "Trusted lifecycle public key must use Ed25519" };
    }
  } catch {
    return { status: "INVALID_INPUT", reason: "Trusted lifecycle public key is invalid" };
  }

  return verifySignedKeyLifecycleManifest(events, manifest, key.keyId, key.publicKeyPem);
}
