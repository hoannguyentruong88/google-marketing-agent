import { createPublicKey } from "node:crypto";
import type { EvidenceFinding } from "./types.js";
import { verifySignedEvidenceManifest } from "./integrity.js";
import type { SignedEvidenceManifest, SignedManifestVerification } from "./integrity.js";
import { parseStrictIsoTimestamp } from "./provenance-integrity.js";

export interface TrustedEd25519Key {
  keyId: string;
  algorithm: "Ed25519";
  publicKeyPem: string;
  status: "ACTIVE" | "REVOKED";
  validFrom: string;
  validUntil: string;
  revokedAt?: string;
}

export type TrustedRegistryVerification =
  | SignedManifestVerification
  | { status: "KEY_NOT_FOUND"; keyId: string }
  | { status: "DUPLICATE_KEY_ID"; keyId: string }
  | { status: "KEY_REVOKED"; keyId: string }
  | { status: "KEY_NOT_YET_VALID"; keyId: string }
  | { status: "KEY_EXPIRED"; keyId: string };

/**
 * Resolves a manifest key against a caller-maintained trusted registry before
 * performing Ed25519 verification. The registry is supplied on each call;
 * this module does not persist, distribute, or bootstrap trust in public keys.
 */
export function verifySignedEvidenceManifestWithRegistry(
  findings: EvidenceFinding[],
  manifest: SignedEvidenceManifest,
  registry: TrustedEd25519Key[],
  now: string = new Date().toISOString(),
): TrustedRegistryVerification {
  const parsedNow = parseStrictIsoTimestamp(now);
  if (!Array.isArray(registry) || !parsedNow.ok) {
    return { status: "INVALID_INPUT", reason: "Trusted registry or verification time is invalid" };
  }
  if (!manifest || typeof manifest.keyId !== "string" || manifest.keyId.trim().length === 0) {
    return { status: "INVALID_INPUT", reason: "Manifest key ID is invalid" };
  }

  const matches = registry.filter(key => key && key.keyId === manifest.keyId);
  if (matches.length === 0) return { status: "KEY_NOT_FOUND", keyId: manifest.keyId };
  if (matches.length > 1) return { status: "DUPLICATE_KEY_ID", keyId: manifest.keyId };

  const key = matches[0];
  if (key.algorithm !== "Ed25519" || typeof key.publicKeyPem !== "string" ||
      key.publicKeyPem.trim().length === 0 ||
      (key.status !== "ACTIVE" && key.status !== "REVOKED")) {
    return { status: "INVALID_INPUT", reason: "Trusted key metadata is invalid" };
  }

  const parsedValidFrom = parseStrictIsoTimestamp(key.validFrom);
  const parsedValidUntil = parseStrictIsoTimestamp(key.validUntil);
  if (!parsedValidFrom.ok || !parsedValidUntil.ok || parsedValidFrom.epochMs >= parsedValidUntil.epochMs) {
    return { status: "INVALID_INPUT", reason: "Trusted key validity window is invalid" };
  }
  if (key.status === "REVOKED") {
    if (key.revokedAt !== undefined && !parseStrictIsoTimestamp(key.revokedAt).ok) {
      return { status: "INVALID_INPUT", reason: "Trusted key revocation time is invalid" };
    }
    return { status: "KEY_REVOKED", keyId: key.keyId };
  }
  if (parsedNow.epochMs < parsedValidFrom.epochMs) return { status: "KEY_NOT_YET_VALID", keyId: key.keyId };
  if (parsedNow.epochMs >= parsedValidUntil.epochMs) return { status: "KEY_EXPIRED", keyId: key.keyId };

  try {
    if (createPublicKey(key.publicKeyPem).asymmetricKeyType !== "ed25519") {
      return { status: "INVALID_INPUT", reason: "Trusted public key must use Ed25519" };
    }
  } catch {
    return { status: "INVALID_INPUT", reason: "Trusted public key is invalid" };
  }

  return verifySignedEvidenceManifest(findings, manifest, key.keyId, key.publicKeyPem);
}
