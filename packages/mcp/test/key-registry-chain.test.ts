import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  createChainedKeyRegistrySnapshot,
  verifyChainedKeyRegistrySnapshot,
} from "../src/competitor-intelligence/key-registry-chain.js";
import type { TrustedEd25519Key } from "../src/competitor-intelligence/key-registry.js";

describe("V1.15 chained registry snapshots and rollback detection", () => {
  const registryKey = generateKeyPairSync("ed25519");
  const signer = generateKeyPairSync("ed25519");
  const publicKeyPem = registryKey.publicKey.export({ type: "spki", format: "pem" }).toString();
  const privateSignerPem = signer.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicSignerPem = signer.publicKey.export({ type: "spki", format: "pem" }).toString();
  const registry: TrustedEd25519Key[] = [{
    keyId: "registry-key", algorithm: "Ed25519", publicKeyPem, status: "ACTIVE",
    validFrom: "2026-01-01T00:00:00.000Z", validUntil: "2027-01-01T00:00:00.000Z",
  }];

  it("verifies genesis and the next linked snapshot", () => {
    const first = createChainedKeyRegistrySnapshot(registry, 1, null, "snapshot-signer", privateSignerPem);
    const firstResult = verifyChainedKeyRegistrySnapshot(registry, first,
      { sequence: 0, snapshotSha256: null }, "snapshot-signer", publicSignerPem);
    expect(firstResult.status).toBe("VERIFIED");
    if (firstResult.status !== "VERIFIED") return;
    const second = createChainedKeyRegistrySnapshot(registry, 2, firstResult.snapshotSha256,
      "snapshot-signer", privateSignerPem);
    expect(verifyChainedKeyRegistrySnapshot(registry, second,
      { sequence: 1, snapshotSha256: firstResult.snapshotSha256 }, "snapshot-signer", publicSignerPem))
      .toMatchObject({ status: "VERIFIED", sequence: 2 });
  });

  it("detects rollback to a previously valid snapshot", () => {
    const first = createChainedKeyRegistrySnapshot(registry, 1, null, "snapshot-signer", privateSignerPem);
    expect(verifyChainedKeyRegistrySnapshot(registry, first,
      { sequence: 1, snapshotSha256: "a".repeat(64) }, "snapshot-signer", publicSignerPem))
      .toMatchObject({ status: "ROLLBACK_DETECTED" });
  });

  it("rejects a broken predecessor link and sequence gap", () => {
    const next = createChainedKeyRegistrySnapshot(registry, 3, "b".repeat(64), "snapshot-signer", privateSignerPem);
    expect(verifyChainedKeyRegistrySnapshot(registry, next,
      { sequence: 1, snapshotSha256: "a".repeat(64) }, "snapshot-signer", publicSignerPem))
      .toMatchObject({ status: "CHAIN_MISMATCH" });
  });

  it("detects tampering and malformed checkpoint", () => {
    const first = createChainedKeyRegistrySnapshot(registry, 1, null, "snapshot-signer", privateSignerPem);
    expect(verifyChainedKeyRegistrySnapshot(registry, { ...first, signature: "tampered" },
      { sequence: 0, snapshotSha256: null }, "snapshot-signer", publicSignerPem))
      .toMatchObject({ status: "SIGNATURE_MISMATCH" });
    expect(verifyChainedKeyRegistrySnapshot(registry, first,
      { sequence: 2, snapshotSha256: "z".repeat(64) }, "snapshot-signer", publicSignerPem))
      .toMatchObject({ status: "INVALID_INPUT" });
  });
});
