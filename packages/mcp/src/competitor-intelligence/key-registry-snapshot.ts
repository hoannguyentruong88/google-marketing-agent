import { createHash, createPrivateKey, createPublicKey, sign, verify as verifySignature } from "node:crypto";
import type { TrustedEd25519Key } from "./key-registry.js";
import { parseStrictIsoTimestamp } from "./provenance-integrity.js";

const UNSAFE_KEY_ID_CHARS = /[\r\n\u0000-\u001f\u007f]/;

export interface SignedKeyRegistrySnapshot {
  version: "competitor-key-registry-snapshot-v1";
  algorithm: "Ed25519";
  signerKeyId: string;
  keyCount: number;
  registrySha256: string;
  signature: string;
}

export type KeyRegistrySnapshotVerification =
  | { status: "VERIFIED"; signerKeyId: string; registrySha256: string; keyCount: number }
  | { status: "SIGNATURE_MISMATCH"; signerKeyId: string }
  | { status: "INVALID_INPUT"; reason: string };

function canonicalRegistry(registry: TrustedEd25519Key[]): string {
  if (!Array.isArray(registry)) throw new TypeError("Registry must be an array");
  const seen = new Set<string>();
  const normalized = registry.map(key => {
    if (!key || typeof key.keyId !== "string" || key.keyId.trim().length === 0 ||
        key.algorithm !== "Ed25519" || typeof key.publicKeyPem !== "string" ||
        key.publicKeyPem.trim().length === 0 ||
        (key.status !== "ACTIVE" && key.status !== "REVOKED")) {
      throw new TypeError("Registry key metadata is invalid");
    }
    if (seen.has(key.keyId)) throw new TypeError("Registry key IDs must be unique");
    seen.add(key.keyId);
    const parsedValidFrom = parseStrictIsoTimestamp(key.validFrom);
    const parsedValidUntil = parseStrictIsoTimestamp(key.validUntil);
    if (!parsedValidFrom.ok || !parsedValidUntil.ok || parsedValidFrom.epochMs >= parsedValidUntil.epochMs) {
      throw new TypeError("Registry key validity window is invalid");
    }
    if (key.status === "REVOKED" && key.revokedAt !== undefined && !parseStrictIsoTimestamp(key.revokedAt).ok) {
      throw new TypeError("Registry key revocation time is invalid");
    }
    try {
      if (createPublicKey(key.publicKeyPem).asymmetricKeyType !== "ed25519") {
        throw new TypeError("Registry public key must use Ed25519");
      }
    } catch {
      throw new TypeError("Registry public key is invalid");
    }
    return {
      keyId: key.keyId,
      algorithm: key.algorithm,
      publicKeyPem: key.publicKeyPem,
      status: key.status,
      validFrom: key.validFrom,
      validUntil: key.validUntil,
      ...(key.revokedAt === undefined ? {} : { revokedAt: key.revokedAt }),
    };
  }).sort((a, b) => a.keyId.localeCompare(b.keyId));
  return JSON.stringify(normalized);
}

export function computeKeyRegistrySnapshotSha256(registry: TrustedEd25519Key[]): string {
  return createHash("sha256")
    .update("competitor-key-registry-snapshot-v1\n" + canonicalRegistry(registry), "utf8")
    .digest("hex");
}

function snapshotPayload(snapshot: Omit<SignedKeyRegistrySnapshot, "signature">): string {
  return [
    snapshot.version,
    snapshot.algorithm,
    snapshot.signerKeyId,
    String(snapshot.keyCount),
    snapshot.registrySha256,
  ].join("\n");
}

/** Signs a canonical registry snapshot. The signing private key remains caller-managed. */
export function createSignedKeyRegistrySnapshot(
  registry: TrustedEd25519Key[],
  signerKeyId: string,
  privateKeyPem: string,
): SignedKeyRegistrySnapshot {
  if (typeof signerKeyId !== "string" || signerKeyId.trim().length === 0 || UNSAFE_KEY_ID_CHARS.test(signerKeyId)) {
    throw new TypeError("signerKeyId must be a non-empty string without control or newline characters");
  }
  if (typeof privateKeyPem !== "string" || privateKeyPem.trim().length === 0) {
    throw new TypeError("A PEM-encoded Ed25519 private key is required");
  }
  const unsigned: Omit<SignedKeyRegistrySnapshot, "signature"> = {
    version: "competitor-key-registry-snapshot-v1",
    algorithm: "Ed25519",
    signerKeyId,
    keyCount: registry.length,
    registrySha256: computeKeyRegistrySnapshotSha256(registry),
  };
  const privateKey = createPrivateKey(privateKeyPem);
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new TypeError("A PEM-encoded Ed25519 private key is required");
  }
  return {
    ...unsigned,
    signature: sign(null, Buffer.from(snapshotPayload(unsigned), "utf8"), privateKey).toString("base64"),
  };
}

/**
 * Verifies a snapshot using a public key and expected signer ID obtained from
 * an independently trusted source. The snapshot does not establish its own trust.
 */
export function verifySignedKeyRegistrySnapshot(
  registry: TrustedEd25519Key[],
  snapshot: SignedKeyRegistrySnapshot,
  expectedSignerKeyId: string,
  trustedSignerPublicKeyPem: string,
): KeyRegistrySnapshotVerification {
  if (!snapshot || snapshot.version !== "competitor-key-registry-snapshot-v1" ||
      snapshot.algorithm !== "Ed25519" || typeof snapshot.signerKeyId !== "string" ||
      UNSAFE_KEY_ID_CHARS.test(snapshot.signerKeyId) ||
      !Number.isSafeInteger(snapshot.keyCount) || snapshot.keyCount < 0 ||
      typeof snapshot.registrySha256 !== "string" || !/^[a-f0-9]{64}$/.test(snapshot.registrySha256) ||
      typeof snapshot.signature !== "string" || typeof expectedSignerKeyId !== "string" ||
      expectedSignerKeyId.length === 0 || UNSAFE_KEY_ID_CHARS.test(expectedSignerKeyId) ||
      typeof trustedSignerPublicKeyPem !== "string" ||
      trustedSignerPublicKeyPem.length === 0) {
    return { status: "INVALID_INPUT", reason: "Registry snapshot or trusted signer input is invalid" };
  }
  if (snapshot.signerKeyId !== expectedSignerKeyId) {
    return { status: "INVALID_INPUT", reason: "Snapshot signer ID does not match the trusted signer ID" };
  }
  try {
    if (createPublicKey(trustedSignerPublicKeyPem).asymmetricKeyType !== "ed25519") {
      return { status: "INVALID_INPUT", reason: "Trusted snapshot signer key must use Ed25519" };
    }
    const actualDigest = computeKeyRegistrySnapshotSha256(registry);
    if (snapshot.keyCount !== registry.length || snapshot.registrySha256 !== actualDigest) {
      return { status: "SIGNATURE_MISMATCH", signerKeyId: snapshot.signerKeyId };
    }
    const { signature: _signature, ...unsigned } = snapshot;
    const valid = verifySignature(
      null,
      Buffer.from(snapshotPayload(unsigned), "utf8"),
      createPublicKey(trustedSignerPublicKeyPem),
      Buffer.from(snapshot.signature, "base64"),
    );
    return valid
      ? { status: "VERIFIED", signerKeyId: snapshot.signerKeyId, registrySha256: actualDigest, keyCount: registry.length }
      : { status: "SIGNATURE_MISMATCH", signerKeyId: snapshot.signerKeyId };
  } catch {
    return { status: "INVALID_INPUT", reason: "Unable to verify registry snapshot" };
  }
}
