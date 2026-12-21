import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  computeKeyLifecycleHistorySha256,
  createSignedKeyLifecycleManifest,
  verifySignedKeyLifecycleManifest,
} from "../src/competitor-intelligence/key-lifecycle-integrity.js";
import type { KeyLifecycleEvent } from "../src/competitor-intelligence/key-lifecycle.js";

describe("V1.12 signed key lifecycle manifests", () => {
  const events: KeyLifecycleEvent[] = [
    { eventId: "evt-1", keyId: "key-a", action: "REGISTERED", occurredAt: "2026-12-20T00:00:00.000Z" },
    { eventId: "evt-2", keyId: "key-a", action: "ROTATED", occurredAt: "2026-12-20T01:00:00.000Z", replacementKeyId: "key-b" },
  ];
  const pair = generateKeyPairSync("ed25519");
  const privateKeyPem = pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicKeyPem = pair.publicKey.export({ type: "spki", format: "pem" }).toString();

  it("creates and verifies a signed lifecycle manifest", () => {
    const manifest = createSignedKeyLifecycleManifest(events, "audit-key-1", privateKeyPem);
    expect(verifySignedKeyLifecycleManifest(events, manifest, "audit-key-1", publicKeyPem))
      .toMatchObject({ status: "VERIFIED", eventCount: 2 });
  });

  it("detects event content changes and reordering", () => {
    const manifest = createSignedKeyLifecycleManifest(events, "audit-key-1", privateKeyPem);
    const changed = [{ ...events[0], reason: "altered" }, events[1]];
    const reordered = [...events].reverse();
    expect(verifySignedKeyLifecycleManifest(changed, manifest, "audit-key-1", publicKeyPem))
      .toMatchObject({ status: "SIGNATURE_MISMATCH" });
    expect(verifySignedKeyLifecycleManifest(reordered, manifest, "audit-key-1", publicKeyPem))
      .toMatchObject({ status: "INVALID_INPUT" });
    expect(computeKeyLifecycleHistorySha256(events)).not.toBe(computeKeyLifecycleHistorySha256(changed));
  });

  it("rejects a signature modified after signing", () => {
    const manifest = createSignedKeyLifecycleManifest(events, "audit-key-1", privateKeyPem);
    const tampered = { ...manifest, signature: Buffer.from("tampered").toString("base64") };
    expect(verifySignedKeyLifecycleManifest(events, tampered, "audit-key-1", publicKeyPem))
      .toMatchObject({ status: "SIGNATURE_MISMATCH" });
  });

  it("requires a caller-trusted matching key ID", () => {
    const manifest = createSignedKeyLifecycleManifest(events, "audit-key-1", privateKeyPem);
    expect(verifySignedKeyLifecycleManifest(events, manifest, "other-key", publicKeyPem))
      .toMatchObject({ status: "INVALID_INPUT" });
  });

  it("rejects invalid history and malformed manifests", () => {
    expect(() => createSignedKeyLifecycleManifest([
      { eventId: "x", keyId: "unknown", action: "REVOKED", occurredAt: "2026-12-20T00:00:00.000Z" },
    ], "audit-key-1", privateKeyPem)).toThrow("invalid key lifecycle history");
    const manifest = createSignedKeyLifecycleManifest(events, "audit-key-1", privateKeyPem);
    expect(verifySignedKeyLifecycleManifest(events, { ...manifest, eventCount: -1 }, "audit-key-1", publicKeyPem))
      .toMatchObject({ status: "INVALID_INPUT" });
  });
});
