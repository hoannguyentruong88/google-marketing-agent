import { describe, expect, it } from "vitest";
import { validateKeyLifecycleHistory, type KeyLifecycleEvent } from "../src/competitor-intelligence/key-lifecycle.js";

const at = "2026-12-20T00:00:00.000Z";

describe("V1.11 key lifecycle history", () => {
  it("derives active and revoked keys from registration and rotation events", () => {
    const events: KeyLifecycleEvent[] = [
      { eventId: "e1", keyId: "key-a", action: "REGISTERED", occurredAt: at },
      { eventId: "e2", keyId: "key-a", action: "ROTATED", occurredAt: "2026-12-20T01:00:00.000Z", replacementKeyId: "key-b" },
      { eventId: "e3", keyId: "key-b", action: "REVOKED", occurredAt: "2026-12-20T02:00:00.000Z", reason: "Compromised" },
    ];
    expect(validateKeyLifecycleHistory(events)).toEqual({
      status: "VALID", activeKeyIds: [], revokedKeyIds: ["key-a", "key-b"], eventCount: 3,
    });
  });

  it("rejects duplicate event IDs and out-of-order timestamps", () => {
    expect(validateKeyLifecycleHistory([
      { eventId: "same", keyId: "a", action: "REGISTERED", occurredAt: at },
      { eventId: "same", keyId: "b", action: "REGISTERED", occurredAt: at },
    ])).toMatchObject({ status: "INVALID_HISTORY", reason: "Duplicate lifecycle event ID" });

    expect(validateKeyLifecycleHistory([
      { eventId: "e1", keyId: "a", action: "REGISTERED", occurredAt: at },
      { eventId: "e2", keyId: "b", action: "REGISTERED", occurredAt: "2026-12-19T23:59:59.000Z" },
    ])).toMatchObject({ status: "INVALID_HISTORY" });
  });

  it("rejects rotation or revocation of unknown or inactive keys", () => {
    expect(validateKeyLifecycleHistory([
      { eventId: "e1", keyId: "missing", action: "REVOKED", occurredAt: at },
    ])).toMatchObject({ status: "INVALID_HISTORY" });
    expect(validateKeyLifecycleHistory([
      { eventId: "e1", keyId: "a", action: "REGISTERED", occurredAt: at },
      { eventId: "e2", keyId: "a", action: "REVOKED", occurredAt: at },
      { eventId: "e3", keyId: "a", action: "REVOKED", occurredAt: at },
    ])).toMatchObject({ status: "INVALID_HISTORY" });
  });

  it("requires a new unused replacement ID for rotation", () => {
    expect(validateKeyLifecycleHistory([
      { eventId: "e1", keyId: "a", action: "REGISTERED", occurredAt: at },
      { eventId: "e2", keyId: "a", action: "ROTATED", occurredAt: at, replacementKeyId: "a" },
    ])).toMatchObject({ status: "INVALID_HISTORY" });
  });

  it("supports explicit revocation without replacement", () => {
    expect(validateKeyLifecycleHistory([
      { eventId: "e1", keyId: "a", action: "REGISTERED", occurredAt: at },
      { eventId: "e2", keyId: "a", action: "REVOKED", occurredAt: at, reason: "Retired" },
    ])).toMatchObject({ status: "VALID", activeKeyIds: [], revokedKeyIds: ["a"] });
  });

  it("accepts an empty history as an empty valid state", () => {
    expect(validateKeyLifecycleHistory([])).toEqual({
      status: "VALID", activeKeyIds: [], revokedKeyIds: [], eventCount: 0,
    });
  });
});
