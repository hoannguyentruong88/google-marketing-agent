import { createHash, createPrivateKey, createPublicKey, sign, verify as verifySignature } from "node:crypto";
import type { TrustedEd25519Key } from "./key-registry.js";
import { computeKeyRegistrySnapshotSha256 } from "./key-registry-snapshot.js";

export interface ChainedKeyRegistrySnapshot {
  version: "competitor-key-registry-chain-v1";
  sequence: number;
  previousSnapshotSha256: string | null;
  registrySha256: string;
  signerKeyId: string;
  signature: string;
}

export interface TrustedRegistryCheckpoint {
  sequence: number;
  snapshotSha256: string | null;
}

export type ChainedSnapshotVerification =
  | { status: "VERIFIED"; sequence: number; snapshotSha256: string; registrySha256: string }
  | { status: "ROLLBACK_DETECTED"; sequence: number; expectedMinimumSequence: number }
  | { status: "CHAIN_MISMATCH"; sequence: number }
  | { status: "SIGNATURE_MISMATCH"; sequence: number }
  | { status: "INVALID_INPUT"; reason: string };

function payload(snapshot: Omit<ChainedKeyRegistrySnapshot, "signature">): string {
  return [
    snapshot.version,
    String(snapshot.sequence),
    snapshot.previousSnapshotSha256 ?? "GENESIS",
    snapshot.registrySha256,
    snapshot.signerKeyId,
  ].join("\n");
}

export function computeChainedSnapshotSha256(snapshot: ChainedKeyRegistrySnapshot): string {
  const { signature: _signature, ...unsigned } = snapshot;
  return createHash("sha256")
    .update("competitor-key-registry-chain-envelope-v1\n" + payload(unsigned) + "\n" + snapshot.signature, "utf8")
    .digest("hex");
}

const UNSAFE_KEY_ID_CHARS = /[\r\n\u0000-\u001f\u007f]/;

export function createChainedKeyRegistrySnapshot(
  registry: TrustedEd25519Key[],
  sequence: number,
  previousSnapshotSha256: string | null,
  signerKeyId: string,
  privateKeyPem: string,
): ChainedKeyRegistrySnapshot {
  if (!Number.isSafeInteger(sequence) || sequence < 1 ||
      (previousSnapshotSha256 !== null && !/^[a-f0-9]{64}$/.test(previousSnapshotSha256)) ||
      typeof signerKeyId !== "string" || signerKeyId.trim().length === 0 || UNSAFE_KEY_ID_CHARS.test(signerKeyId) ||
      typeof privateKeyPem !== "string" || privateKeyPem.trim().length === 0) {
    throw new TypeError("Chained snapshot metadata is invalid");
  }
  if ((sequence === 1) !== (previousSnapshotSha256 === null)) {
    throw new TypeError("Only the genesis snapshot may omit its predecessor digest");
  }
  const unsigned: Omit<ChainedKeyRegistrySnapshot, "signature"> = {
    version: "competitor-key-registry-chain-v1",
    sequence,
    previousSnapshotSha256,
    registrySha256: computeKeyRegistrySnapshotSha256(registry),
    signerKeyId,
  };
  const privateKey = createPrivateKey(privateKeyPem);
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Chained snapshot signing private key must use Ed25519");
  }
  return {
    ...unsigned,
    signature: sign(null, Buffer.from(payload(unsigned), "utf8"), privateKey).toString("base64"),
  };
}

/**
 * Anti-rollback verification requires a checkpoint persisted outside the
 * untrusted snapshot stream. Without a trusted checkpoint, old valid snapshots
 * cannot be distinguished from the latest valid snapshot.
 */
export function verifyChainedKeyRegistrySnapshot(
  registry: TrustedEd25519Key[],
  snapshot: ChainedKeyRegistrySnapshot,
  checkpoint: TrustedRegistryCheckpoint,
  expectedSignerKeyId: string,
  trustedSignerPublicKeyPem: string,
): ChainedSnapshotVerification {
  if (!snapshot || snapshot.version !== "competitor-key-registry-chain-v1" ||
      !Number.isSafeInteger(snapshot.sequence) || snapshot.sequence < 1 ||
      !Number.isSafeInteger(checkpoint?.sequence) || checkpoint.sequence < 0 ||
      (checkpoint.snapshotSha256 !== null && !/^[a-f0-9]{64}$/.test(checkpoint.snapshotSha256)) ||
      (snapshot.previousSnapshotSha256 !== null && !/^[a-f0-9]{64}$/.test(snapshot.previousSnapshotSha256)) ||
      !/^[a-f0-9]{64}$/.test(snapshot.registrySha256) ||
      typeof snapshot.signature !== "string" || typeof snapshot.signerKeyId !== "string" ||
      UNSAFE_KEY_ID_CHARS.test(snapshot.signerKeyId) ||
      snapshot.signerKeyId !== expectedSignerKeyId ||
      typeof trustedSignerPublicKeyPem !== "string" || trustedSignerPublicKeyPem.length === 0 ||
      ((snapshot.sequence === 1) !== (snapshot.previousSnapshotSha256 === null)) ||
      ((checkpoint.sequence === 0) !== (checkpoint.snapshotSha256 === null))) {
    return { status: "INVALID_INPUT", reason: "Snapshot or trusted checkpoint is invalid" };
  }
  if (snapshot.sequence <= checkpoint.sequence) {
    return { status: "ROLLBACK_DETECTED", sequence: snapshot.sequence, expectedMinimumSequence: checkpoint.sequence + 1 };
  }
  if (snapshot.sequence !== checkpoint.sequence + 1 ||
      snapshot.previousSnapshotSha256 !== checkpoint.snapshotSha256) {
    return { status: "CHAIN_MISMATCH", sequence: snapshot.sequence };
  }
  try {
    if (createPublicKey(trustedSignerPublicKeyPem).asymmetricKeyType !== "ed25519") {
      return { status: "INVALID_INPUT", reason: "Trusted signer key must use Ed25519" };
    }
    if (computeKeyRegistrySnapshotSha256(registry) !== snapshot.registrySha256) {
      return { status: "SIGNATURE_MISMATCH", sequence: snapshot.sequence };
    }
    const { signature: _signature, ...unsigned } = snapshot;
    const valid = verifySignature(null, Buffer.from(payload(unsigned), "utf8"),
      createPublicKey(trustedSignerPublicKeyPem), Buffer.from(snapshot.signature, "base64"));
    if (!valid) return { status: "SIGNATURE_MISMATCH", sequence: snapshot.sequence };
    return {
      status: "VERIFIED",
      sequence: snapshot.sequence,
      snapshotSha256: computeChainedSnapshotSha256(snapshot),
      registrySha256: snapshot.registrySha256,
    };
  } catch {
    return { status: "INVALID_INPUT", reason: "Unable to verify chained registry snapshot" };
  }
}
