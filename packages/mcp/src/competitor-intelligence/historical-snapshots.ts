import { createHash } from "node:crypto";
import {
  detectCompetitorPageChanges,
  fingerprintPublicPageSnapshot,
  type CompetitorPageChangeReport,
  type PublicPageFingerprint,
  type PublicPageSnapshotInput,
} from "./change-detection.js";
import { parseStrictIsoTimestamp } from "./provenance-integrity.js";
import { canonicalizeJson } from "./integrity.js";

export interface HistoricalSnapshotEntry {
  sequence: number;
  snapshotId: string;
  normalizedUrl: string;
  observedAt: string;
  rawContentSha256: string;
  meaningfulContentSha256: string;
  predecessorChainSha256: string | null;
  entryChainSha256: string;
  fingerprint: PublicPageFingerprint;
}

export interface SnapshotTransition {
  fromSnapshotId: string;
  toSnapshotId: string;
  changeReport: CompetitorPageChangeReport;
}

export interface CompetitorSnapshotHistory {
  normalizedUrl: string;
  entries: ReadonlyArray<HistoricalSnapshotEntry>;
  transitions: ReadonlyArray<SnapshotTransition>;
  meaningfulChangeCount: number;
  noiseOnlyCount: number;
  unchangedCount: number;
  historySha256: string;
  limitations: string[];
}

export interface SnapshotHistoryCheckpoint {
  normalizedUrl: string;
  sequence: number;
  entryChainSha256: string;
}

export type SnapshotHistoryVerification =
  | { status: "VERIFIED"; normalizedUrl: string; sequence: number; historySha256: string }
  | { status: "ROLLBACK_DETECTED"; expectedMinimumSequence: number; actualSequence: number; reason: string }
  | { status: "TAMPERED"; sequence?: number; reason: string }
  | { status: "INVALID_INPUT"; reason: string };

const SHA256_HEX = /^[a-f0-9]{64}$/;

function computeChainHash(
  sequence: number,
  predecessor: string | null,
  fp: Pick<PublicPageFingerprint, "snapshotId" | "normalizedUrl" | "observedAt" | "rawContentSha256" | "meaningfulContentSha256">,
): string {
  const payload = canonicalizeJson({
    version: "competitor-snapshot-history-v1.52",
    sequence,
    predecessor,
    snapshotId: fp.snapshotId,
    normalizedUrl: fp.normalizedUrl,
    observedAt: fp.observedAt,
    rawContentSha256: fp.rawContentSha256,
    meaningfulContentSha256: fp.meaningfulContentSha256,
  });
  return createHash("sha256").update(payload, "utf8").digest("hex");
}

/**
 * Builds an immutable, chronologically chained historical snapshot ledger for a single public competitor URL.
 * Rejects duplicate snapshot IDs, cross-URL snapshots, and out-of-order timestamps.
 */
export function buildCompetitorSnapshotHistory(
  snapshots: PublicPageSnapshotInput[],
): CompetitorSnapshotHistory {
  if (!Array.isArray(snapshots) || snapshots.length === 0) {
    throw new Error("At least one public page snapshot is required to build snapshot history");
  }

  const seenIds = new Set<string>();
  const entries: HistoricalSnapshotEntry[] = [];
  const transitions: SnapshotTransition[] = [];
  let expectedUrl: string | null = null;
  let prevEpochMs = Number.NEGATIVE_INFINITY;
  let prevChainHash: string | null = null;

  for (let i = 0; i < snapshots.length; i++) {
    const raw = snapshots[i];
    const fp = fingerprintPublicPageSnapshot(raw);
    if (seenIds.has(fp.snapshotId)) {
      throw new Error(`Duplicate snapshotId in competitor history: ${fp.snapshotId}`);
    }
    seenIds.add(fp.snapshotId);

    if (expectedUrl === null) {
      expectedUrl = fp.normalizedUrl;
    } else if (fp.normalizedUrl !== expectedUrl) {
      throw new Error(`All snapshots in a URL history must match ${expectedUrl}; got ${fp.normalizedUrl}`);
    }

    const parsedTime = parseStrictIsoTimestamp(fp.observedAt);
    if (!parsedTime.ok) {
      throw new Error(`Snapshot ${fp.snapshotId} has invalid observedAt timestamp`);
    }
    if (parsedTime.epochMs < prevEpochMs) {
      throw new Error(`Snapshot ${fp.snapshotId} observedAt (${fp.observedAt}) precedes previous snapshot timestamp`);
    }

    const entryChainSha256 = computeChainHash(i + 1, prevChainHash, fp);
    entries.push({
      sequence: i + 1,
      snapshotId: fp.snapshotId,
      normalizedUrl: fp.normalizedUrl,
      observedAt: fp.observedAt,
      rawContentSha256: fp.rawContentSha256,
      meaningfulContentSha256: fp.meaningfulContentSha256,
      predecessorChainSha256: prevChainHash,
      entryChainSha256,
      fingerprint: fp,
    });

    if (i > 0) {
      transitions.push({
        fromSnapshotId: entries[i - 1].snapshotId,
        toSnapshotId: fp.snapshotId,
        changeReport: detectCompetitorPageChanges(snapshots[i - 1], raw),
      });
    }

    prevEpochMs = parsedTime.epochMs;
    prevChainHash = entryChainSha256;
  }

  return {
    normalizedUrl: expectedUrl!,
    entries,
    transitions,
    meaningfulChangeCount: transitions.filter(t => t.changeReport.status === "MEANINGFUL_CHANGE").length,
    noiseOnlyCount: transitions.filter(t => t.changeReport.status === "NOISE_ONLY").length,
    unchangedCount: transitions.filter(t => t.changeReport.status === "UNCHANGED").length,
    historySha256: prevChainHash!,
    limitations: [
      "Snapshot history covers caller-supplied point-in-time public HTML snapshots only; intermediate changes between snapshots are not observed.",
      "Anti-rollback detection requires comparing against an externally persisted SnapshotHistoryCheckpoint.",
    ],
  };
}

/**
 * Verifies the hash chain, sequence continuity, chronological ordering, and optional external checkpoint
 * of a serialized CompetitorSnapshotHistory. Detects tampering, deletion, truncation, and reordering.
 */
export function verifyCompetitorSnapshotHistory(
  history: CompetitorSnapshotHistory,
  expectedCheckpoint?: SnapshotHistoryCheckpoint,
): SnapshotHistoryVerification {
  if (!history || typeof history !== "object" || !Array.isArray(history.entries) || history.entries.length === 0) {
    return { status: "INVALID_INPUT", reason: "Snapshot history must contain at least one entry" };
  }
  if (typeof history.normalizedUrl !== "string" || !history.normalizedUrl.trim()) {
    return { status: "INVALID_INPUT", reason: "Snapshot history normalizedUrl is invalid" };
  }
  if (typeof history.historySha256 !== "string" || !SHA256_HEX.test(history.historySha256)) {
    return { status: "INVALID_INPUT", reason: "Snapshot historySha256 is invalid" };
  }
  if (expectedCheckpoint !== undefined) {
    if (
      !expectedCheckpoint ||
      typeof expectedCheckpoint.normalizedUrl !== "string" ||
      !Number.isSafeInteger(expectedCheckpoint.sequence) ||
      expectedCheckpoint.sequence < 1 ||
      typeof expectedCheckpoint.entryChainSha256 !== "string" ||
      !SHA256_HEX.test(expectedCheckpoint.entryChainSha256)
    ) {
      return { status: "INVALID_INPUT", reason: "Expected snapshot checkpoint is invalid" };
    }
    if (expectedCheckpoint.normalizedUrl !== history.normalizedUrl) {
      return { status: "TAMPERED", reason: "History URL does not match expected checkpoint URL" };
    }
    if (history.entries.length < expectedCheckpoint.sequence) {
      return {
        status: "ROLLBACK_DETECTED",
        expectedMinimumSequence: expectedCheckpoint.sequence,
        actualSequence: history.entries.length,
        reason: `Snapshot history length (${history.entries.length}) is shorter than checkpoint sequence (${expectedCheckpoint.sequence})`,
      };
    }
  }

  const seenIds = new Set<string>();
  let prevChainHash: string | null = null;
  let prevEpochMs = Number.NEGATIVE_INFINITY;

  for (let i = 0; i < history.entries.length; i++) {
    const entry = history.entries[i];
    const expectedSequence = i + 1;
    if (!entry || typeof entry !== "object") {
      return { status: "INVALID_INPUT", reason: `Entry at index ${i} is malformed` };
    }
    if (entry.sequence !== expectedSequence) {
      return { status: "TAMPERED", sequence: expectedSequence, reason: `Expected sequence ${expectedSequence} but found ${entry.sequence}` };
    }
    if (entry.normalizedUrl !== history.normalizedUrl) {
      return { status: "TAMPERED", sequence: expectedSequence, reason: "Entry normalizedUrl diverges from history normalizedUrl" };
    }
    if (typeof entry.snapshotId !== "string" || !entry.snapshotId.trim() || seenIds.has(entry.snapshotId)) {
      return { status: "TAMPERED", sequence: expectedSequence, reason: "Entry snapshotId is blank or duplicated" };
    }
    seenIds.add(entry.snapshotId);

    const parsedTime = parseStrictIsoTimestamp(entry.observedAt);
    if (!parsedTime.ok) {
      return { status: "TAMPERED", sequence: expectedSequence, reason: `Entry observedAt is invalid: ${parsedTime.reason}` };
    }
    if (parsedTime.epochMs < prevEpochMs) {
      return { status: "TAMPERED", sequence: expectedSequence, reason: "Snapshot timestamps are out of chronological order" };
    }
    if (!SHA256_HEX.test(entry.rawContentSha256) || !SHA256_HEX.test(entry.meaningfulContentSha256)) {
      return { status: "TAMPERED", sequence: expectedSequence, reason: "Entry content SHA-256 digest is malformed" };
    }
    if (entry.predecessorChainSha256 !== prevChainHash) {
      return { status: "TAMPERED", sequence: expectedSequence, reason: "Predecessor chain hash mismatch (possible deletion or reordering)" };
    }
    const recomputed = computeChainHash(expectedSequence, prevChainHash, entry);
    if (entry.entryChainSha256 !== recomputed) {
      return { status: "TAMPERED", sequence: expectedSequence, reason: "Entry chain hash mismatch (record content was modified)" };
    }

    if (entry.fingerprint) {
      if (
        entry.fingerprint.snapshotId !== entry.snapshotId ||
        entry.fingerprint.observedAt !== entry.observedAt ||
        entry.fingerprint.rawContentSha256 !== entry.rawContentSha256 ||
        entry.fingerprint.meaningfulContentSha256 !== entry.meaningfulContentSha256
      ) {
        return { status: "TAMPERED", sequence: expectedSequence, reason: "Embedded fingerprint metadata disagrees with chain entry" };
      }
    }

    prevChainHash = recomputed;
    prevEpochMs = parsedTime.epochMs;
  }

  if (history.historySha256 !== prevChainHash) {
    return { status: "TAMPERED", reason: "Top-level historySha256 does not match terminal entryChainSha256" };
  }

  if (expectedCheckpoint !== undefined) {
    const anchor = history.entries[expectedCheckpoint.sequence - 1];
    if (anchor.entryChainSha256 !== expectedCheckpoint.entryChainSha256) {
      return {
        status: "TAMPERED",
        sequence: expectedCheckpoint.sequence,
        reason: `Entry at checkpoint sequence ${expectedCheckpoint.sequence} does not match trusted checkpoint hash (history rewritten or reordered)`,
      };
    }
  }

  return {
    status: "VERIFIED",
    normalizedUrl: history.normalizedUrl,
    sequence: history.entries.length,
    historySha256: prevChainHash!,
  };
}

/** Creates a checkpoint from a VERIFIED snapshot history result for external rollback-protected persistence. */
export function createSnapshotHistoryCheckpoint(
  verification: SnapshotHistoryVerification,
): SnapshotHistoryCheckpoint {
  if (verification.status !== "VERIFIED") {
    throw new Error(`Cannot create checkpoint from non-verified history (${verification.status})`);
  }
  return {
    normalizedUrl: verification.normalizedUrl,
    sequence: verification.sequence,
    entryChainSha256: verification.historySha256,
  };
}
