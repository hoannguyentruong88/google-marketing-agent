// Applied changes per account, one JSON line each, with what's needed to revert them.
// All entries are sanitized via the centralized redaction engine before persistence.

import { appendFileSync, chmodSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { configPaths } from "./config.js";
import { redactString, redactValue } from "./redaction.js";

export type Op = { entity: string; operation: "create" | "update" | "remove"; resource: any };
export type Snapshot = { entity: string; resource_name: string; values: Record<string, unknown> };
export type ChangeEntry = {
  id: string;
  at: string;
  account: string;
  product: "ads" | "gtm" | "ga4";
  tool: string;
  summary: string;
  ops?: Op[];
  before?: Snapshot[];
  created?: { entity: string; resource_name: string }[];
  snapshotError?: string;
  notSnapshotted?: string[];
  [k: string]: unknown;
};

const file = (alias: string) => join(configPaths().changes, `${alias}.jsonl`);

function safeFallbackEntry(
  id: string,
  at: string,
  alias: string,
  e: Omit<ChangeEntry, "id" | "at" | "account">,
  reason: string,
): ChangeEntry {
  const safeProduct: ChangeEntry["product"] =
    e?.product === "ads" || e?.product === "gtm" || e?.product === "ga4" ? e.product : "ads";
  const safeTool =
    typeof e?.tool === "string"
      ? redactString(e.tool, { boundary: "changelog" }).value
      : "unknown_tool";
  return {
    id,
    at,
    account: alias,
    product: safeProduct,
    tool: safeTool,
    summary: "[REDACTED:CHANGELOG_PAYLOAD_TRUNCATED]",
    redacted: true,
    redactionFallback: reason,
  };
}

/**
 * Sanitizes a changelog entry before persistence while preserving audit metadata,
 * non-sensitive resource structures, and `<N bytes>` binary size markers.
 */
export function sanitizeChangeEntry(entry: ChangeEntry): ChangeEntry {
  const rv = redactValue(entry, {
    boundary: "changelog",
    preserveByteSizeMarkers: true,
    preserveSecretRefs: true,
  });
  if (rv.value && typeof rv.value === "object" && !Array.isArray(rv.value)) {
    return rv.value as ChangeEntry;
  }
  return safeFallbackEntry(
    entry.id,
    entry.at,
    entry.account,
    entry,
    typeof rv.value === "string" ? rv.value : "[REDACTED:SANITIZATION_ERROR]",
  );
}

export function appendChange(alias: string, e: Omit<ChangeEntry, "id" | "at" | "account">): ChangeEntry {
  const id = randomUUID().slice(0, 8);
  const at = new Date().toISOString();
  const rawEntry = { id, at, account: alias, ...e } as ChangeEntry;
  const sanitized = sanitizeChangeEntry(rawEntry);

  const dir = configPaths().changes;
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);

  let line: string;
  let persisted = sanitized;
  try {
    line = JSON.stringify(sanitized);
  } catch {
    persisted = safeFallbackEntry(id, at, alias, e, "[REDACTED:NON_SERIALIZABLE_OUTPUT]");
    line = JSON.stringify(persisted);
  }

  appendFileSync(file(alias), line + "\n", { mode: 0o600 });
  chmodSync(file(alias), 0o600); // an existing file keeps its old mode
  return persisted;
}

export function listChanges(alias: string, limit = 20): ChangeEntry[] {
  if (!existsSync(file(alias))) return [];
  const lines = readFileSync(file(alias), "utf8").trim().split("\n").filter(Boolean);
  return lines.slice(-limit).reverse().flatMap((l) => {
    try {
      return [JSON.parse(l) as ChangeEntry];
    } catch {
      return []; // a truncated line must not block every rollback
    }
  });
}

export function getChange(alias: string, id: string): ChangeEntry | undefined {
  return listChanges(alias, Number.MAX_SAFE_INTEGER).find((e) => e.id === id);
}
