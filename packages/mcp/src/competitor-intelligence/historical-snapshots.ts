import { createHash } from "node:crypto";
import {
  detectCompetitorPageChanges,
  fingerprintPublicPageSnapshot,
  type CompetitorPageChangeReport,
  type PublicPageFingerprint,
  type PublicPageSnapshotInput,
} from "./change-detection.js";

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

function computeChainHash(
  sequence: number,
  predecessor: string | null,
  fp: PublicPageFingerprint,
): string {
  const payload = JSON.stringify({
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

    const epochMs = Date.parse(fp.observedAt);
    if (epochMs < prevEpochMs) {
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

    prevEpochMs = epochMs;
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
    ],
  };
}
