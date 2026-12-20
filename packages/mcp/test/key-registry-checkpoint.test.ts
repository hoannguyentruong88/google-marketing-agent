import { describe, expect, it } from "vitest";
import { advanceTrustedRegistryCheckpoint } from "../src/competitor-intelligence/key-registry-checkpoint.js";

describe("V1.17 trusted registry checkpoint advancement", () => {
  const initial = { sequence: 0, snapshotSha256: null };

  it("advances only to the next verified snapshot", () => {
    expect(advanceTrustedRegistryCheckpoint(initial, {
      status: "VERIFIED", sequence: 1, snapshotSha256: "a".repeat(64), registrySha256: "b".repeat(64),
    })).toMatchObject({ status: "ADVANCED", checkpoint: { sequence: 1, snapshotSha256: "a".repeat(64) } });
  });

  it("rejects non-verified or skipped snapshots", () => {
    expect(advanceTrustedRegistryCheckpoint(initial, {
      status: "SIGNATURE_MISMATCH", sequence: 1,
    })).toMatchObject({ status: "REJECTED" });
    expect(advanceTrustedRegistryCheckpoint(initial, {
      status: "VERIFIED", sequence: 2, snapshotSha256: "a".repeat(64), registrySha256: "b".repeat(64),
    })).toMatchObject({ status: "REJECTED" });
  });

  it("rejects malformed checkpoints and digests", () => {
    expect(advanceTrustedRegistryCheckpoint({ sequence: 1, snapshotSha256: "bad" }, {
      status: "VERIFIED", sequence: 2, snapshotSha256: "a".repeat(64), registrySha256: "b".repeat(64),
    })).toMatchObject({ status: "REJECTED" });
    expect(advanceTrustedRegistryCheckpoint(initial, {
      status: "VERIFIED", sequence: 1, snapshotSha256: "bad", registrySha256: "b".repeat(64),
    })).toMatchObject({ status: "REJECTED" });
  });
});
