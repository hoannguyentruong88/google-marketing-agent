import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { createSignedKeyLifecycleManifest } from "../src/competitor-intelligence/key-lifecycle-integrity.js";
import { verifySignedKeyLifecycleManifestWithRegistry, type TrustedLifecycleVerificationKey } from "../src/competitor-intelligence/key-lifecycle-registry.js";
import type { KeyLifecycleEvent } from "../src/competitor-intelligence/key-lifecycle.js";

describe("V1.13 trusted registry lifecycle manifest verification", () => {
  const events: KeyLifecycleEvent[] = [
    { eventId: "e1", keyId: "audit-key", action: "REGISTERED", occurredAt: "2026-12-20T00:00:00.000Z" },
  ];
  const pair = generateKeyPairSync("ed25519");
  const privateKeyPem = pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicKeyPem = pair.publicKey.export({ type: "spki", format: "pem" }).toString();
  const manifest = createSignedKeyLifecycleManifest(events, "audit-key", privateKeyPem);
  const key: TrustedLifecycleVerificationKey = {
    keyId: "audit-key", algorithm: "Ed25519", publicKeyPem, status: "ACTIVE",
    validFrom: "2026-01-01T00:00:00.000Z", validUntil: "2027-01-01T00:00:00.000Z",
  };
  const now = "2026-12-20T00:00:00.000Z";

  it("verifies using the unique active, valid registry key", () => {
    expect(verifySignedKeyLifecycleManifestWithRegistry(events, manifest, [key], now))
      .toMatchObject({ status: "VERIFIED", keyId: "audit-key" });
  });

  it("rejects missing and duplicate key IDs", () => {
    expect(verifySignedKeyLifecycleManifestWithRegistry(events, manifest, [], now))
      .toMatchObject({ status: "KEY_NOT_FOUND" });
    expect(verifySignedKeyLifecycleManifestWithRegistry(events, manifest, [key, key], now))
      .toMatchObject({ status: "DUPLICATE_KEY_ID" });
  });

  it("rejects revoked, not-yet-valid, and expired keys", () => {
    expect(verifySignedKeyLifecycleManifestWithRegistry(events, manifest, [{ ...key, status: "REVOKED" }], now))
      .toMatchObject({ status: "KEY_REVOKED" });
    expect(verifySignedKeyLifecycleManifestWithRegistry(events, manifest, [key], "2025-12-20T00:00:00.000Z"))
      .toMatchObject({ status: "KEY_NOT_YET_VALID" });
    expect(verifySignedKeyLifecycleManifestWithRegistry(events, manifest, [key], "2027-01-01T00:00:00.000Z"))
      .toMatchObject({ status: "KEY_EXPIRED" });
  });

  it("rejects malformed registry metadata and invalid verification time", () => {
    expect(verifySignedKeyLifecycleManifestWithRegistry(events, manifest, [{ ...key, validUntil: "bad" }], now))
      .toMatchObject({ status: "INVALID_INPUT" });
    expect(verifySignedKeyLifecycleManifestWithRegistry(events, manifest, [key], "bad-time"))
      .toMatchObject({ status: "INVALID_INPUT" });
  });

  it("detects lifecycle history tampering after registry resolution", () => {
    const changed = [{ ...events[0], reason: "tampered" }];
    expect(verifySignedKeyLifecycleManifestWithRegistry(changed, manifest, [key], now))
      .toMatchObject({ status: "SIGNATURE_MISMATCH" });
  });
});
