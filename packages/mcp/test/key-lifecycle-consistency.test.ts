import { describe, expect, it } from "vitest";
import { validateRegistryLifecycleConsistency } from "../src/competitor-intelligence/key-lifecycle-consistency.js";
import type { TrustedEd25519Key } from "../src/competitor-intelligence/key-registry.js";
import type { KeyLifecycleEvent } from "../src/competitor-intelligence/key-lifecycle.js";

describe("V1.16 registry and lifecycle state consistency", () => {
  const events: KeyLifecycleEvent[] = [
    { eventId: "e1", keyId: "old-key", action: "REGISTERED", occurredAt: "2026-01-01T00:00:00.000Z" },
    { eventId: "e2", keyId: "old-key", action: "ROTATED", replacementKeyId: "new-key", occurredAt: "2026-02-01T00:00:00.000Z" },
  ];
  const registry: TrustedEd25519Key[] = [
    { keyId: "old-key", algorithm: "Ed25519", publicKeyPem: "PEM_VALIDATION_IS_OUTSIDE_SCOPE", status: "REVOKED", validFrom: "2026-01-01T00:00:00.000Z", validUntil: "2027-01-01T00:00:00.000Z" },
    { keyId: "new-key", algorithm: "Ed25519", publicKeyPem: "PEM_VALIDATION_IS_OUTSIDE_SCOPE", status: "ACTIVE", validFrom: "2026-02-01T00:00:00.000Z", validUntil: "2027-02-01T00:00:00.000Z" },
  ];

  it("accepts matching lifecycle and registry states", () => {
    expect(validateRegistryLifecycleConsistency(events, registry))
      .toMatchObject({ status: "CONSISTENT", activeKeyIds: ["new-key"], revokedKeyIds: ["old-key"] });
  });

  it("rejects state mismatch and missing keys", () => {
    expect(validateRegistryLifecycleConsistency(events, [{ ...registry[0], status: "ACTIVE" }, registry[1]]))
      .toMatchObject({ status: "INCONSISTENT", keyId: "old-key" });
    expect(validateRegistryLifecycleConsistency(events, [registry[1]]))
      .toMatchObject({ status: "INCONSISTENT", keyId: "old-key" });
  });

  it("rejects duplicate and extra registry keys", () => {
    expect(validateRegistryLifecycleConsistency(events, [...registry, registry[1]]))
      .toMatchObject({ status: "INCONSISTENT", keyId: "new-key" });
    expect(validateRegistryLifecycleConsistency(events, [...registry, { ...registry[1], keyId: "extra-key" }]))
      .toMatchObject({ status: "INCONSISTENT", keyId: "extra-key" });
  });

  it("rejects invalid lifecycle history", () => {
    expect(validateRegistryLifecycleConsistency([{ ...events[0], action: "ROTATED" }], registry))
      .toMatchObject({ status: "INVALID_INPUT" });
  });
});
