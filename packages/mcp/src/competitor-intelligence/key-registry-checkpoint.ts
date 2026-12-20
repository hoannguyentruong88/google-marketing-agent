import type { ChainedSnapshotVerification, TrustedRegistryCheckpoint } from "./key-registry-chain.js";

export type CheckpointAdvanceResult =
  | { status: "ADVANCED"; checkpoint: TrustedRegistryCheckpoint }
  | { status: "REJECTED"; reason: string };

/**
 * Produces the next checkpoint only from a successful chain verification.
 * The caller must persist it atomically in rollback-protected storage; this
 * helper itself provides no persistence or concurrency guarantees.
 */
export function advanceTrustedRegistryCheckpoint(
  current: TrustedRegistryCheckpoint,
  verification: ChainedSnapshotVerification,
): CheckpointAdvanceResult {
  if (!current || !Number.isSafeInteger(current.sequence) || current.sequence < 0 ||
      (current.sequence === 0 ? current.snapshotSha256 !== null :
        typeof current.snapshotSha256 !== "string" || !/^[a-f0-9]{64}$/.test(current.snapshotSha256))) {
    return { status: "REJECTED", reason: "Current trusted checkpoint is invalid" };
  }
  if (!verification || verification.status !== "VERIFIED") {
    return { status: "REJECTED", reason: "Only a verified snapshot can advance the checkpoint" };
  }
  if (verification.sequence !== current.sequence + 1 ||
      !/^[a-f0-9]{64}$/.test(verification.snapshotSha256)) {
    return { status: "REJECTED", reason: "Verified snapshot does not immediately follow the checkpoint" };
  }
  return {
    status: "ADVANCED",
    checkpoint: {
      sequence: verification.sequence,
      snapshotSha256: verification.snapshotSha256,
    },
  };
}
