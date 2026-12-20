// Prior-state capture for updates and the inverse operations used by ads_rollback. Pure functions.

import { getPath, setPath } from "./paths.js";
import type { ChangeEntry, Op, Snapshot } from "./changelog.js";
import { containsRedactionMarker, isSecretRefEnvelope, redactValue } from "./redaction.js";

// Created resources this rollback can't remove through mutateResources: assets (Google keeps them, unused once the
// ad is removed) and custom segments (own service; remove them in the UI or reuse them via customAudienceId)
const NOT_REMOVABLE = new Set(["asset", "custom_audience"]);

function flatten(obj: Record<string, unknown>, prefix = ""): string[] {
  return Object.entries(obj).flatMap(([k, v]) => {
    if (!prefix && k === "resource_name") return [];
    const path = prefix ? `${prefix}.${k}` : k;
    return v && typeof v === "object" && !Array.isArray(v) && !(v instanceof Uint8Array) ? flatten(v as Record<string, unknown>, path) : [path];
  });
}

const SAFE_NAME = /^customers\/\d+\/[A-Za-z]+\/[\w~]+$/;

function updates(ops: Op[]) {
  return ops
    .filter((op) => op.operation === "update")
    .map((op) => {
      const name = op.resource.resource_name;
      if (typeof name !== "string" || !SAFE_NAME.test(name)) throw new Error(`Refusing to snapshot unexpected resource name: ${JSON.stringify(name)}`);
      return { op, resource_name: name, fields: flatten(op.resource) };
    });
}

// Updates whose fields flatten to nothing (e.g. maximize_conversions: {}) have nothing to select
export const unsnapshotted = (ops: Op[]) => updates(ops).filter((u) => !u.fields.length).map((u) => u.resource_name);

export function snapshotQueries(ops: Op[]) {
  return updates(ops)
    .filter((u) => u.fields.length)
    .map(({ op, resource_name, fields }) => ({
      entity: op.entity,
      resource_name,
      fields,
      booleans: fields.filter((f) => typeof getPath(op.resource, f) === "boolean"),
      gaql: `SELECT ${fields.map((f) => `${op.entity}.${f}`).join(", ")} FROM ${op.entity} WHERE ${op.entity}.resource_name = '${resource_name}'`,
    }));
}

// A field Google returned as unset/absent is recorded as null (never dropped) so rollback can report it.
// Exception: when a row came back and the op sets a boolean, absence means the proto3 default, false.
export function readSnapshot(row: any, q: { entity: string; resource_name: string; fields: string[]; booleans?: string[] }): Snapshot {
  const rawValues: Record<string, unknown> = {};
  for (const f of q.fields) rawValues[f] = getPath(row?.[q.entity], f) ?? (row && q.booleans?.includes(f) ? false : null);
  const rv = redactValue(rawValues, {
    boundary: "changelog",
    preserveByteSizeMarkers: true,
    preserveSecretRefs: true,
  });
  const values: Record<string, unknown> =
    rv.value && typeof rv.value === "object" && !Array.isArray(rv.value)
      ? (rv.value as Record<string, unknown>)
      : Object.fromEntries(q.fields.map((f) => [f, "[REDACTED:SANITIZATION_ERROR]"]));
  return { entity: q.entity, resource_name: q.resource_name, values };
}

export type RollbackPlanStatus =
  | "FULL_ROLLBACK"
  | "PARTIAL_ROLLBACK"
  | "SKIPPED_REDACTED_FIELDS"
  | "NO_REVERTIBLE_OPS";

export interface RollbackPlan {
  status: RollbackPlanStatus;
  ops: Op[];
  skipped: string[];
  redactedSkipped: string[];
  otherSkipped: string[];
  restoredFieldCount: number;
}

/**
 * Bounded depth limit for unresolved SecretRef traversal, aligned with
 * containsRedactionMarker(value, maxDepth = 16) in core/redaction.ts.
 */
export const SECRET_REF_MAX_TRAVERSAL_DEPTH = 16;

/**
 * Recursively checks whether a snapshot value contains an unresolved SecretRefEnvelope.
 * Fails closed (returns true) when nesting exceeds maxDepth or property traversal throws,
 * ensuring deeply nested or hostile values can never slip through as FULL_ROLLBACK.
 */
export function containsUnresolvedSecretRef(
  value: unknown,
  maxDepth = SECRET_REF_MAX_TRAVERSAL_DEPTH,
): boolean {
  const seen = new WeakSet<object>();
  function visit(v: unknown, depth: number): boolean {
    if (!v || typeof v !== "object") return false;
    if (depth > maxDepth) return true;
    if (isSecretRefEnvelope(v)) return true;
    if (seen.has(v)) return false;
    seen.add(v);
    try {
      const keys = Object.keys(v);
      for (let i = 0; i < keys.length; i++) {
        if (visit((v as Record<string, unknown>)[keys[i]], depth + 1)) return true;
      }
      return false;
    } catch {
      return true;
    }
  }
  return visit(value, 0);
}

export function rollbackOps(e: ChangeEntry): RollbackPlan {
  if (e.product !== "ads") throw new Error(`Only Google Ads changes roll back here. For Tag Manager, re-publish the previous version with gtm_publish; for GA4 key events, call ga4_set_key_event again.`);
  if (e.snapshotError) throw new Error(`The prior state wasn't captured for change ${e.id} (${e.snapshotError}), so it can't be reverted automatically.`);
  const ops: Op[] = [];
  const skipped: string[] = [];
  const redactedSkipped: string[] = [];
  const otherSkipped: string[] = [];
  let restoredFieldCount = 0;

  for (const s of e.before ?? []) {
    const resource: Record<string, any> = { resource_name: s.resource_name };
    let restorable = 0;
    for (const [path, v] of Object.entries(s.values)) {
      if (v === null || v === undefined) {
        const msg = `${s.resource_name} ${path} (no prior value recorded) not reverted`;
        otherSkipped.push(msg);
        skipped.push(msg);
      } else if (containsRedactionMarker(v) || containsUnresolvedSecretRef(v)) {
        const msg = `${s.resource_name} ${path} (redacted in changelog; cannot revert automatically) not reverted`;
        redactedSkipped.push(msg);
        skipped.push(msg);
      } else {
        setPath(resource, path, v);
        restorable++;
        restoredFieldCount++;
      }
    }
    if (restorable > 0) ops.push({ entity: s.entity, operation: "update", resource });
  }
  for (const r of e.notSnapshotted ?? []) {
    const msg = `${r} not snapshotted, not reverted`;
    otherSkipped.push(msg);
    skipped.push(msg);
  }
  for (const op of e.ops ?? []) {
    if (op.operation === "remove") {
      const msg = `${op.resource} removal not reverted`;
      otherSkipped.push(msg);
      skipped.push(msg);
    }
  }
  // remove in reverse creation order: criteria/ads, then ad groups, then campaigns, then budgets
  for (const c of [...(e.created ?? [])].reverse()) {
    if (NOT_REMOVABLE.has(c.entity)) {
      const msg = `${c.resource_name} (${c.entity} is not removed automatically)`;
      otherSkipped.push(msg);
      skipped.push(msg);
    } else {
      ops.push({ entity: c.entity, operation: "remove", resource: c.resource_name });
    }
  }

  let status: RollbackPlanStatus;
  if (ops.length === 0) {
    status = redactedSkipped.length > 0 ? "SKIPPED_REDACTED_FIELDS" : "NO_REVERTIBLE_OPS";
  } else if (skipped.length > 0) {
    status = "PARTIAL_ROLLBACK";
  } else {
    status = "FULL_ROLLBACK";
  }

  return { status, ops, skipped, redactedSkipped, otherSkipped, restoredFieldCount };
}
