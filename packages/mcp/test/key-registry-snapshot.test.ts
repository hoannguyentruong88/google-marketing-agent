import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  computeKeyRegistrySnapshotSha256,
  createSignedKeyRegistrySnapshot,
  verifySignedKeyRegistrySnapshot,
} from "../src/competitor-intelligence/key-registry-snapshot.js";
import type { TrustedEd25519Key } from "../src/competitor-intelligence/key-registry.js";

describe("V1.14 signed trusted key registry snapshots", () => {
  const registryPair = generateKeyPairSync("ed25519");
  const registryPublic = registryPair.publicKey.export({ type: "spki", format: "pem" }).toString();
  const signerPair = generateKeyPairSync("ed25519");
  const signerPrivate = signerPair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const signerPublic = signerPair.publicKey.export({ type: "spki", format: "pem" }).toString();
  const registry: TrustedEd25519Key[] = [{
    keyId: "manifest-key", algorithm: "Ed25519", publicKeyPem: registryPublic,
    status: "ACTIVE", validFrom: "2026-01-01T00:00:00.000Z", validUntil: "2027-01-01T00:00:00.000Z",
  }];

  it("signs and verifies a registry snapshot", () => {
    const snapshot = createSignedKeyRegistrySnapshot(registry, "snapshot-signer", signerPrivate);
    expect(verifySignedKeyRegistrySnapshot(registry, snapshot, "snapshot-signer", signerPublic))
      .toMatchObject({ status: "VERIFIED", keyCount: 1 });
  });

  it("canonicalizes registry order deterministically", () => {
    const second = { ...registry[0], keyId: "second-key" };
    expect(computeKeyRegistrySnapshotSha256([...registry, second]))
      .toBe(computeKeyRegistrySnapshotSha256([second, ...registry]));
  });

  it("detects registry content changes and additions", () => {
    const snapshot = createSignedKeyRegistrySnapshot(registry, "snapshot-signer", signerPrivate);
    const changed = [{ ...registry[0], status: "REVOKED" as const }];
    expect(verifySignedKeyRegistrySnapshot(changed, snapshot, "snapshot-signer", signerPublic))
      .toMatchObject({ status: "SIGNATURE_MISMATCH" });
    expect(verifySignedKeyRegistrySnapshot([...registry, { ...registry[0], keyId: "second" }], snapshot, "snapshot-signer", signerPublic))
      .toMatchObject({ status: "SIGNATURE_MISMATCH" });
  });

  it("rejects duplicate IDs, malformed metadata, and signer mismatch", () => {
    expect(() => createSignedKeyRegistrySnapshot([registry[0], registry[0]], "snapshot-signer", signerPrivate))
      .toThrow("unique");
    const snapshot = createSignedKeyRegistrySnapshot(registry, "snapshot-signer", signerPrivate);
    expect(verifySignedKeyRegistrySnapshot(registry, snapshot, "other-signer", signerPublic))
      .toMatchObject({ status: "INVALID_INPUT" });
    expect(verifySignedKeyRegistrySnapshot([{ ...registry[0], validUntil: "bad" }], snapshot, "snapshot-signer", signerPublic))
      .toMatchObject({ status: "INVALID_INPUT" });
  });

  it("rejects a modified signature", () => {
    const snapshot = createSignedKeyRegistrySnapshot(registry, "snapshot-signer", signerPrivate);
    expect(verifySignedKeyRegistrySnapshot(registry, { ...snapshot, signature: "invalid" }, "snapshot-signer", signerPublic))
      .toMatchObject({ status: "SIGNATURE_MISMATCH" });
  });
});
