import type { EvidenceFinding, EvidenceProvenance } from "./types.js";
import { validateEvidenceProvenance } from "./provenance-integrity.js";
import { stripTrackingParamsFromUrl } from "./change-detection.js";

export type ConsistencyStatus = "CONSISTENT" | "CONFLICT" | "SINGLE_SOURCE" | "INCOMPATIBLE";

export type IncompatibilityKind =
  | "PERIOD_MISMATCH"
  | "MEASUREMENT_DEFINITION_MISMATCH"
  | "SEGMENT_MISMATCH"
  | "VALUE_TYPE_MISMATCH"
  | "MISSING_COMPARISON_DIMENSIONS"
  | "INVALID_PROVENANCE";

export interface ConsistencyIncompatibility {
  kind: IncompatibilityKind;
  category: string;
  scope: EvidenceFinding["scope"];
  evidenceIds: string[];
  reason: string;
}

export interface CrossSourceComparisonGroup {
  groupKey: string;
  category: string;
  scope: EvidenceFinding["scope"];
  intent: string;
  market: string;
  device: "desktop" | "mobile" | "tablet" | "all";
  dateRange: { start: string; end: string };
  measurement: string;
  status: ConsistencyStatus;
  independentSourceCount: number;
  totalRecordCount: number;
  evidenceIds: string[];
  preservedFindings: ReadonlyArray<EvidenceFinding>;
  preservedProvenance: Array<{ findingId: string; provenance: EvidenceProvenance | null }>;
  conflictDetails: string[];
  limitations: string[];
}

export interface CrossSourceConsistencyReport {
  overallStatus: "CONSISTENT" | "CONFLICTS_DETECTED" | "INCOMPLETE";
  compatibleGroups: CrossSourceComparisonGroup[];
  incompatibilities: ConsistencyIncompatibility[];
  excludedFindingIds: string[];
  limitations: string[];
}

export interface CrossSourceConsistencyOptions {
  /** Maximum allowed relative spread between numeric values from independent sources before flagging CONFLICT (default 0.15). */
  numericRelativeTolerance?: number;
}

function normalizeText(value: string): string {
  return value.trim().toLowerCase().replace(/\s+/g, " ");
}

function isValidDateOnly(value: string): boolean {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

function canonicalSourceUrl(url: string): string {
  return stripTrackingParamsFromUrl(url);
}

/**
 * Computes canonical source identity for duplicate suppression and source-independence counting.
 * For public competitor pages with a sourceUrl, identity is anchored on the canonical public URL
 * (tracking params/fragments stripped) so repeated scrapes with distinct sourceRecordId values
 * cannot artificially inflate independentSourceCount.
 */
export function getCanonicalSourceIdentity(finding: EvidenceFinding): string {
  const isPublicPage =
    finding.sourcePlane === "PUBLIC_COMPETITOR" || finding.provenance?.sourceType === "public_page";
  if (isPublicPage && finding.sourceUrl?.trim()) {
    return `url:${canonicalSourceUrl(finding.sourceUrl)}`;
  }
  if (finding.provenance?.sourceRecordId?.trim()) {
    return `record:${finding.provenance.sourceType}:${finding.provenance.sourceRecordId.trim()}`;
  }
  if (finding.sourceUrl?.trim()) {
    return `url:${canonicalSourceUrl(finding.sourceUrl)}`;
  }
  return `source:${finding.sourcePlane}:${normalizeText(finding.sourceName)}:${finding.observedAt}`;
}

function resolveMeasurementDefinition(finding: EvidenceFinding): string {
  const fromComparison = finding.comparison?.measurement ? normalizeText(finding.comparison.measurement) : "";
  const fromProvenance = finding.provenance?.measurementDefinition ? normalizeText(finding.provenance.measurementDefinition) : "";
  if (fromComparison && fromProvenance && fromComparison !== fromProvenance) {
    return "__CONFLICT__";
  }
  return fromComparison || fromProvenance;
}

function compareFindingValues(
  items: EvidenceFinding[],
  tolerance: number,
  label: string,
): { status: "CONSISTENT" | "CONFLICT" | "INCOMPATIBLE"; detail?: string } {
  const withValues = items.filter(r => r.value !== undefined && r.value !== null);
  if (withValues.length < 2) return { status: "CONSISTENT" };

  const valueTypes = new Set(withValues.map(r => typeof r.value));
  if (valueTypes.size > 1) {
    return {
      status: "INCOMPATIBLE",
      detail: `${label} reported incompatible value types (${[...valueTypes].sort().join(", ")})`,
    };
  }
  if (valueTypes.has("number")) {
    const nums = withValues.map(r => r.value as number);
    if (nums.some(n => !Number.isFinite(n))) {
      return { status: "INCOMPATIBLE", detail: `${label} reported a non-finite numeric value.` };
    }
    const min = Math.min(...nums);
    const max = Math.max(...nums);
    const denom = Math.max(Math.abs(min), Math.abs(max), 1);
    const relativeSpread = Math.round(((max - min) / denom) * 10_000) / 10_000;
    if (relativeSpread > tolerance) {
      return {
        status: "CONFLICT",
        detail: `${label} numeric values diverge (min=${min}, max=${max}, relativeSpread=${relativeSpread} > tolerance=${tolerance}).`,
      };
    }
    return { status: "CONSISTENT" };
  }
  if (valueTypes.has("boolean")) {
    return new Set(withValues.map(r => r.value as boolean)).size > 1
      ? { status: "CONFLICT", detail: `${label} boolean observations disagree.` }
      : { status: "CONSISTENT" };
  }
  if (valueTypes.has("string")) {
    const uniqueStrings = new Set(withValues.map(r => normalizeText(r.value as string)));
    return uniqueStrings.size > 1
      ? { status: "CONFLICT", detail: `${label} categorical/text observations differ (${[...uniqueStrings].sort().join(" vs ")}).` }
      : { status: "CONSISTENT" };
  }
  const serialized = new Set(withValues.map(r => JSON.stringify(r.value)));
  return serialized.size > 1
    ? { status: "CONFLICT", detail: `${label} structured values differ.` }
    : { status: "CONSISTENT" };
}

/**
 * Compares compatible evidence across independent sources without merging incomparable periods,
 * segments, scopes, or measurement definitions. Detects both cross-source and intra-source conflicts
 * while preserving all original findings and provenance.
 */
export function evaluateCrossSourceConsistency(
  findings: EvidenceFinding[],
  options: CrossSourceConsistencyOptions = {},
): CrossSourceConsistencyReport {
  if (!Array.isArray(findings)) {
    throw new Error("Findings must be an array");
  }
  const tolerance = options.numericRelativeTolerance ?? 0.15;
  if (typeof tolerance !== "number" || !Number.isFinite(tolerance) || tolerance < 0 || tolerance > 1) {
    throw new Error("numericRelativeTolerance must be a finite number between 0 and 1");
  }

  const incompatibilities: ConsistencyIncompatibility[] = [];
  const excludedFindingIds: string[] = [];
  const validFindings: EvidenceFinding[] = [];

  for (const finding of findings) {
    if (!finding || typeof finding !== "object") {
      throw new Error("Each evidence finding must be an object");
    }
    if (finding.provenance !== undefined) {
      const check = validateEvidenceProvenance(finding);
      if (check.status === "INVALID") {
        excludedFindingIds.push(finding.id);
        incompatibilities.push({
          kind: "INVALID_PROVENANCE",
          category: finding.category,
          scope: finding.scope,
          evidenceIds: [finding.id],
          reason: `Excluded from cross-source comparison due to invalid provenance: ${check.reason}`,
        });
        continue;
      }
    }
    const c = finding.comparison;
    if (
      !c ||
      !c.intent?.trim() ||
      !c.market?.trim() ||
      !c.measurement?.trim() ||
      !isValidDateOnly(c.dateRange?.start) ||
      !isValidDateOnly(c.dateRange?.end) ||
      c.dateRange.start > c.dateRange.end
    ) {
      excludedFindingIds.push(finding.id);
      incompatibilities.push({
        kind: "MISSING_COMPARISON_DIMENSIONS",
        category: finding.category,
        scope: finding.scope,
        evidenceIds: [finding.id],
        reason: "Excluded because explicit valid comparison dimensions (intent, market, device, dateRange, measurement) are required.",
      });
      continue;
    }
    if (resolveMeasurementDefinition(finding) === "__CONFLICT__") {
      excludedFindingIds.push(finding.id);
      incompatibilities.push({
        kind: "MEASUREMENT_DEFINITION_MISMATCH",
        category: finding.category,
        scope: finding.scope,
        evidenceIds: [finding.id],
        reason: "Finding provenance.measurementDefinition conflicts with comparison.measurement.",
      });
      continue;
    }
    validFindings.push(finding);
  }

  const topicBuckets = new Map<string, EvidenceFinding[]>();
  for (const f of validFindings) {
    const key = JSON.stringify([normalizeText(f.category), f.scope, normalizeText(f.comparison!.intent), normalizeText(f.comparison!.market)]);
    topicBuckets.set(key, [...(topicBuckets.get(key) ?? []), f]);
  }
  for (const items of topicBuckets.values()) {
    if (items.length < 2) continue;
    const sortedIds = items.map(i => i.id).sort((a, b) => a.localeCompare(b));
    const periods = new Set(items.map(i => `${i.comparison!.dateRange.start}..${i.comparison!.dateRange.end}`));
    const measurements = new Set(items.map(i => resolveMeasurementDefinition(i)));
    const devices = new Set(items.map(i => i.comparison!.device));
    if (periods.size > 1) {
      incompatibilities.push({
        kind: "PERIOD_MISMATCH",
        category: items[0].category,
        scope: items[0].scope,
        evidenceIds: sortedIds,
        reason: `Evidence spans multiple incompatible date ranges (${[...periods].sort().join(", ")}); records are kept separate.`,
      });
    }
    if (measurements.size > 1) {
      incompatibilities.push({
        kind: "MEASUREMENT_DEFINITION_MISMATCH",
        category: items[0].category,
        scope: items[0].scope,
        evidenceIds: sortedIds,
        reason: `Evidence uses incompatible measurement definitions (${[...measurements].sort().join(", ")}); records are not combined.`,
      });
    }
    if (devices.size > 1) {
      incompatibilities.push({
        kind: "SEGMENT_MISMATCH",
        category: items[0].category,
        scope: items[0].scope,
        evidenceIds: sortedIds,
        reason: `Evidence spans distinct device segments (${[...devices].sort().join(", ")}); records are not combined.`,
      });
    }
  }

  const exactGroups = new Map<string, EvidenceFinding[]>();
  for (const f of validFindings) {
    const c = f.comparison!;
    const groupKey = JSON.stringify([
      normalizeText(f.category),
      f.scope,
      normalizeText(c.intent),
      normalizeText(c.market),
      c.device,
      c.dateRange.start,
      c.dateRange.end,
      resolveMeasurementDefinition(f),
    ]);
    exactGroups.set(groupKey, [...(exactGroups.get(groupKey) ?? []), f]);
  }

  const compatibleGroups: CrossSourceComparisonGroup[] = [];
  for (const [groupKey, items] of [...exactGroups.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const sortedItems = [...items].sort((a, b) => a.id.localeCompare(b.id));
    const bySource = new Map<string, EvidenceFinding[]>();
    for (const item of sortedItems) {
      const sid = getCanonicalSourceIdentity(item);
      bySource.set(sid, [...(bySource.get(sid) ?? []), item]);
    }
    const independentSourceCount = bySource.size;
    const conflictDetails: string[] = [];
    const limitations: string[] = [];

    if (sortedItems.length > independentSourceCount) {
      limitations.push(`Detected ${sortedItems.length - independentSourceCount} duplicate record(s) from the same source identity; duplicates are preserved but not treated as independent corroboration.`);
    }

    // Check intra-source conflicts across duplicate records sharing the same source identity.
    let intraSourceIncompatible = false;
    for (const [sid, list] of [...bySource.entries()].sort(([a], [b]) => a.localeCompare(b))) {
      if (list.length < 2) continue;
      const intra = compareFindingValues(list, tolerance, `Intra-source records for ${sid}`);
      if (intra.status === "CONFLICT" && intra.detail) {
        conflictDetails.push(intra.detail);
      } else if (intra.status === "INCOMPATIBLE" && intra.detail) {
        intraSourceIncompatible = true;
        conflictDetails.push(intra.detail);
        incompatibilities.push({
          kind: "VALUE_TYPE_MISMATCH",
          category: sortedItems[0].category,
          scope: sortedItems[0].scope,
          evidenceIds: list.map(i => i.id),
          reason: intra.detail,
        });
      }
    }

    let status: ConsistencyStatus;
    if (intraSourceIncompatible) {
      status = "INCOMPATIBLE";
    } else if (conflictDetails.length > 0) {
      status = "CONFLICT";
    } else if (independentSourceCount < 2) {
      status = "SINGLE_SOURCE";
      limitations.push("Only one independent source exists for this exact segment/period/measurement; cross-source verification is not established.");
    } else {
      const sourceRepresentatives = [...bySource.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([, list]) => list[0]);
      const withValues = sourceRepresentatives.filter(r => r.value !== undefined && r.value !== null);
      if (withValues.length < 2) {
        status = "CONSISTENT";
        limitations.push("Independent sources share matching dimensions but fewer than two carry comparable scalar values; qualitative review required.");
      } else {
        const cross = compareFindingValues(sourceRepresentatives, tolerance, "Independent sources");
        status = cross.status;
        if (cross.detail) {
          conflictDetails.push(cross.detail);
          if (cross.status === "INCOMPATIBLE") {
            incompatibilities.push({
              kind: "VALUE_TYPE_MISMATCH",
              category: sortedItems[0].category,
              scope: sortedItems[0].scope,
              evidenceIds: sortedItems.map(i => i.id),
              reason: cross.detail,
            });
          }
        }
      }
    }

    const first = sortedItems[0];
    compatibleGroups.push({
      groupKey,
      category: first.category,
      scope: first.scope,
      intent: first.comparison!.intent,
      market: first.comparison!.market,
      device: first.comparison!.device,
      dateRange: { ...first.comparison!.dateRange },
      measurement: first.comparison!.measurement,
      status,
      independentSourceCount,
      totalRecordCount: sortedItems.length,
      evidenceIds: sortedItems.map(i => i.id),
      preservedFindings: sortedItems,
      preservedProvenance: sortedItems.map(i => ({ findingId: i.id, provenance: i.provenance ? { ...i.provenance } : null })),
      conflictDetails,
      limitations: [...new Set([...limitations, ...sortedItems.flatMap(i => i.limitations)])],
    });
  }

  const hasConflict = compatibleGroups.some(g => g.status === "CONFLICT" || g.status === "INCOMPATIBLE");
  const hasVerifiedPair = compatibleGroups.some(g => g.status === "CONSISTENT" && g.independentSourceCount >= 2);
  const overallStatus = hasConflict
    ? "CONFLICTS_DETECTED"
    : hasVerifiedPair
      ? "CONSISTENT"
      : "INCOMPLETE";

  const limitations = [...new Set([
    ...compatibleGroups.flatMap(g => g.limitations),
    ...incompatibilities.map(i => i.reason),
  ])];

  return {
    overallStatus,
    compatibleGroups,
    incompatibilities,
    excludedFindingIds: excludedFindingIds.sort((a, b) => a.localeCompare(b)),
    limitations,
  };
}
