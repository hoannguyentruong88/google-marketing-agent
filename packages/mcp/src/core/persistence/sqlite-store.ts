// SQLite WAL persistence store (P3.2.1): short BEGIN IMMEDIATE transactions, monotonic fencing tokens,
// CAS transitions, mandatory P3.1 redaction before write, non-destructive JSONL import, and verified backup/restore.

import { createHash, randomUUID } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { configPaths } from "../config.js";
import { containsRedactionMarker, redactError, redactString, redactValue } from "../redaction.js";
import { containsUnresolvedSecretRef } from "../snapshot.js";
import { CURRENT_SCHEMA_VERSION, applySchemaMigrations, getSchemaVersion } from "./schema.js";
import { BetterSqlite3Driver, createBetterSqlite3Driver } from "./sqlite-driver.js";
import {
  ALLOWED_STATE_TRANSITIONS,
  NON_TERMINAL_OPERATION_STATES,
  PersistenceError,
  isTerminalOperationState,
  isTerminalStepState,
  type BackupResult,
  type BeginOperationIntentInput,
  type BeginOperationIntentResult,
  type ClaimStepAttemptInput,
  type ClaimStepAttemptResult,
  type CompleteStepAttemptInput,
  type CompleteStepAttemptResult,
  type FencingAllocation,
  type LegacyImportSummary,
  type ListOperationsOptions,
  type MarkCrashedInFlightInput,
  type MarkCrashedInFlightResult,
  type OperationEventRecord,
  type OperationProduct,
  type OperationRecord,
  type OperationState,
  type OperationStepInput,
  type OperationStepRecord,
  type PersistedErrorRecord,
  type RecordSnapshotInput,
  type RecoveryInspection,
  type RestoreResult,
  type SnapshotRecord,
  type SqliteDriver,
  type SqliteStoreOptions,
  type StepState,
  type TransitionOperationInput,
} from "./types.js";

const ALIAS_PATTERN = /^[a-z0-9][a-z0-9-]*$/;
const VALID_PRODUCTS = new Set<OperationProduct>(["ads", "gtm", "ga4"]);
const STRICT_ISO_TIMESTAMP_PATTERN =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const CONTROL_CHAR_PATTERN = /[\x00-\x1f\x7f]/;
const MAX_IDENTIFIER_LENGTH = 256;
const SAFE_OPAQUE_TRACE_ID_PATTERN = /^[A-Za-z0-9._:-]{4,128}$/;
const EMBEDDED_IDENTIFIER_SECRET_PATTERN =
  /(?:^|[-_:/\s])(?:ya29\.[A-Za-z0-9._-]{16,}|1\/\/[0-9A-Za-z_-]{16,}|AIza[0-9A-Za-z_-]{20,}|GOCSPX-[0-9A-Za-z_-]{10,}|-----BEGIN\s+[A-Z ]*PRIVATE KEY-----)/;

/**
 * Single shared validator for opaque provider request/trace IDs across persistence and execution.
 * Reuses P3.1 redactString() + containsRedactionMarker() and rejects prefix-attached secrets.
 */
export function sanitizeOpaqueTraceId(candidate: unknown): string | undefined {
  if (typeof candidate !== "string") return undefined;
  const trimmed = candidate.trim();
  if (!SAFE_OPAQUE_TRACE_ID_PATTERN.test(trimmed)) return undefined;
  if (containsRedactionMarker(trimmed)) return undefined;
  if (EMBEDDED_IDENTIFIER_SECRET_PATTERN.test(trimmed)) return undefined;
  if (redactString(trimmed, { boundary: "changelog" }).redacted) return undefined;
  return trimmed;
}

interface RawOperationRow {
  op_id: string;
  account: string;
  product: OperationProduct;
  tool: string;
  summary: string;
  state: OperationState;
  fencing_token: number;
  version: number;
  idempotency_key: string | null;
  provider_request_id: string | null;
  request_payload_json: string | null;
  result_payload_json: string | null;
  error_json: string | null;
  redacted: number;
  created_at: string;
  updated_at: string;
}

interface RawEventRow {
  event_id: number;
  op_id: string;
  fencing_token: number;
  from_state: OperationState | null;
  to_state: OperationState;
  event_type: string;
  detail_json: string | null;
  created_at: string;
}

interface RawSnapshotRow {
  snapshot_id: number;
  op_id: string;
  entity: string;
  resource_name: string;
  values_json: string;
  contains_redacted: number;
  created_at: string;
}

interface RawStepRow {
  op_id: string;
  step_index: number;
  step_name: string;
  step_state: StepState;
  attempt_count: number;
  fencing_token: number;
  version: number;
  provider_request_id: string | null;
  artifact_json: string | null;
  error_json: string | null;
  redacted: number;
  claimed_at: string | null;
  created_at: string;
  updated_at: string;
}

function validateAlias(alias: string): string {
  if (typeof alias !== "string" || !ALIAS_PATTERN.test(alias)) {
    throw new PersistenceError(
      "INVALID_ALIAS",
      `Invalid account alias: must match ${ALIAS_PATTERN.source}`,
    );
  }
  return alias;
}

function validateSafeIdentifier(fieldName: string, raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_IDENTIFIER_LENGTH || CONTROL_CHAR_PATTERN.test(trimmed)) {
    throw new PersistenceError(
      "INVALID_STATE_TRANSITION",
      `${fieldName} must be a non-empty identifier <= ${MAX_IDENTIFIER_LENGTH} chars without control characters`,
    );
  }
  const check = redactString(trimmed, { boundary: "changelog" });
  if (
    check.redacted ||
    containsRedactionMarker(trimmed) ||
    EMBEDDED_IDENTIFIER_SECRET_PATTERN.test(trimmed)
  ) {
    throw new PersistenceError(
      "REDACTION_FAILED",
      `${fieldName} must not contain secret-like material or redaction markers`,
    );
  }
  return trimmed;
}

function normalizeLegacyTimestamp(raw: unknown): { value: string; redacted: boolean } {
  if (typeof raw === "string" && STRICT_ISO_TIMESTAMP_PATTERN.test(raw) && !Number.isNaN(Date.parse(raw))) {
    return { value: raw, redacted: false };
  }
  const redacted =
    typeof raw === "string" &&
    raw.length > 0 &&
    (redactString(raw, { boundary: "changelog" }).redacted || containsRedactionMarker(raw));
  return { value: new Date(0).toISOString(), redacted };
}

function validateProduct(product: unknown): OperationProduct {
  if (typeof product === "string" && VALID_PRODUCTS.has(product as OperationProduct)) {
    return product as OperationProduct;
  }
  throw new PersistenceError(
    "INVALID_STATE_TRANSITION",
    `Invalid product "${String(product)}": expected "ads", "gtm", or "ga4"`,
  );
}

function sanitizeText(value: string): { value: string; redacted: boolean } {
  try {
    const res = redactString(value, { boundary: "changelog" });
    return {
      value: res.value,
      redacted: res.redacted || containsRedactionMarker(res.value),
    };
  } catch (err) {
    throw new PersistenceError("REDACTION_FAILED", "Failed to redact text before SQLite write", { cause: err });
  }
}

function sanitizeJsonValue(value: unknown): {
  json: string;
  redacted: boolean;
  containsRedacted: boolean;
  sanitizedValue: unknown;
} {
  try {
    const res = redactValue(value, {
      boundary: "changelog",
      preserveByteSizeMarkers: true,
      preserveSecretRefs: true,
    });
    const json = JSON.stringify(res.value);
    if (typeof json !== "string") {
      throw new PersistenceError("REDACTION_FAILED", "Sanitized value did not serialize to JSON");
    }
    const containsRedacted =
      res.redacted || containsRedactionMarker(res.value) || containsUnresolvedSecretRef(res.value);
    return {
      json,
      redacted: res.redacted || containsRedacted,
      containsRedacted,
      sanitizedValue: res.value,
    };
  } catch (err) {
    if (err instanceof PersistenceError) throw err;
    throw new PersistenceError("REDACTION_FAILED", "Failed to redact value before SQLite write", { cause: err });
  }
}

function sanitizeSnapshotValues(values: Record<string, unknown>): {
  json: string;
  containsRedacted: boolean;
  sanitizedValues: Record<string, unknown>;
} {
  const res = sanitizeJsonValue(values);
  if (res.sanitizedValue && typeof res.sanitizedValue === "object" && !Array.isArray(res.sanitizedValue)) {
    return {
      json: res.json,
      containsRedacted: res.containsRedacted,
      sanitizedValues: res.sanitizedValue as Record<string, unknown>,
    };
  }
  const fallback: Record<string, unknown> = {
    _redactedSnapshot: typeof res.sanitizedValue === "string" ? res.sanitizedValue : "[REDACTED:SANITIZATION_ERROR]",
  };
  return {
    json: JSON.stringify(fallback),
    containsRedacted: true,
    sanitizedValues: fallback,
  };
}

function sanitizeErrorRecord(err: unknown): { json: string; redacted: boolean; record: PersistedErrorRecord } {
  try {
    const out = redactError(err, { boundary: "changelog" });
    const record: PersistedErrorRecord = {
      message: out.message,
      redacted: out.redacted,
      failedClosed: out.failedClosed,
      findingCount: out.findings.length,
    };
    return {
      json: JSON.stringify(record),
      redacted: out.redacted || out.failedClosed || containsRedactionMarker(out.message),
      record,
    };
  } catch (cause) {
    throw new PersistenceError("REDACTION_FAILED", "Failed to redact error before SQLite write", { cause });
  }
}

function parseJsonOrNull<T = unknown>(raw: string | null): T | null {
  if (raw === null) return null;
  return JSON.parse(raw) as T;
}

function mapOperationRow(row: RawOperationRow): OperationRecord {
  return {
    opId: row.op_id,
    account: row.account,
    product: row.product,
    tool: row.tool,
    summary: row.summary,
    state: row.state,
    fencingToken: row.fencing_token,
    version: row.version,
    idempotencyKey: row.idempotency_key,
    providerRequestId: row.provider_request_id ?? null,
    requestPayload: parseJsonOrNull(row.request_payload_json),
    resultPayload: parseJsonOrNull(row.result_payload_json),
    error: parseJsonOrNull<PersistedErrorRecord>(row.error_json),
    redacted: row.redacted === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapEventRow(row: RawEventRow): OperationEventRecord {
  return {
    eventId: row.event_id,
    opId: row.op_id,
    fencingToken: row.fencing_token,
    fromState: row.from_state,
    toState: row.to_state,
    eventType: row.event_type,
    detail: parseJsonOrNull(row.detail_json),
    createdAt: row.created_at,
  };
}

function mapSnapshotRow(row: RawSnapshotRow): SnapshotRecord {
  return {
    snapshotId: row.snapshot_id,
    opId: row.op_id,
    entity: row.entity,
    resourceName: row.resource_name,
    values: (parseJsonOrNull<Record<string, unknown>>(row.values_json) ?? {}) as Record<string, unknown>,
    containsRedacted: row.contains_redacted === 1,
    createdAt: row.created_at,
  };
}

function mapStepRow(row: RawStepRow): OperationStepRecord {
  return {
    opId: row.op_id,
    stepIndex: row.step_index,
    stepName: row.step_name,
    stepState: row.step_state,
    attemptCount: row.attempt_count === 1 ? 1 : 0,
    fencingToken: row.fencing_token,
    version: row.version,
    providerRequestId: row.provider_request_id ?? null,
    artifact: parseJsonOrNull(row.artifact_json),
    error: parseJsonOrNull<PersistedErrorRecord>(row.error_json),
    redacted: row.redacted === 1,
    claimedAt: row.claimed_at ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function validateAndNormalizeSteps(
  rawSteps: readonly OperationStepInput[] | undefined,
  defaultStepName: string,
): Array<{ stepIndex: number; stepName: string }> {
  if (rawSteps === undefined) {
    return [{ stepIndex: 1, stepName: validateSafeIdentifier("stepName", defaultStepName) }];
  }
  if (!Array.isArray(rawSteps) || rawSteps.length === 0) {
    throw new PersistenceError(
      "INVALID_STATE_TRANSITION",
      "Operation steps must be a non-empty array when provided",
    );
  }
  const sorted = [...rawSteps].sort((a, b) => a.stepIndex - b.stepIndex);
  const out: Array<{ stepIndex: number; stepName: string }> = [];
  for (let i = 0; i < sorted.length; i++) {
    const expectedIndex = i + 1;
    const item = sorted[i];
    if (!Number.isInteger(item.stepIndex) || item.stepIndex !== expectedIndex) {
      throw new PersistenceError(
        "INVALID_STATE_TRANSITION",
        `Operation steps must be strictly contiguous starting at 1 (expected ${expectedIndex}, got ${String(item.stepIndex)})`,
      );
    }
    const safeName = validateSafeIdentifier("stepName", item.stepName);
    out.push({ stepIndex: item.stepIndex, stepName: safeName });
  }
  return out;
}

function applyPosixMode(path: string, mode: number): void {
  if (process.platform === "win32") return;
  if (existsSync(path)) {
    chmodSync(path, mode);
  }
}

function unlinkIfExists(path: string): void {
  if (existsSync(path)) {
    unlinkSync(path);
  }
}

function verifyDatabaseFileReadonly(filepath: string): { integrityOk: boolean; schemaVersion: number } {
  let verifier: BetterSqlite3Driver | undefined;
  try {
    verifier = new BetterSqlite3Driver({ filepath, readonly: true, fileMustExist: true });
    const integrityRows = verifier.pragma<Array<{ integrity_check?: string }>>("integrity_check");
    const integrityOk =
      Array.isArray(integrityRows) &&
      integrityRows.length === 1 &&
      integrityRows[0]?.integrity_check === "ok";
    if (!integrityOk) {
      return { integrityOk: false, schemaVersion: 0 };
    }
    const schemaVersion = getSchemaVersion(verifier);
    return { integrityOk: true, schemaVersion };
  } catch {
    return { integrityOk: false, schemaVersion: 0 };
  } finally {
    verifier?.close({ checkpointOnClose: false });
  }
}

export function resolveAccountDbPath(alias: string): string {
  const safeAlias = validateAlias(alias);
  return join(configPaths().changes, `${safeAlias}.sqlite`);
}

export class SqlitePersistenceStore {
  readonly alias: string;
  readonly dbPath: string;
  readonly driver: SqliteDriver;
  readonly schemaVersion: number;

  constructor(options: SqliteStoreOptions) {
    this.alias = validateAlias(options.alias);
    this.dbPath = options.dbPath ?? resolveAccountDbPath(this.alias);
    const factory = options.driverFactory ?? createBetterSqlite3Driver;
    this.driver = factory({
      filepath: this.dbPath,
      busyTimeoutMs: options.busyTimeoutMs,
      readonly: false,
    });
    try {
      this.schemaVersion = applySchemaMigrations(this.driver);
      this.driver.enforceFilePermissions();
    } catch (err) {
      this.driver.close({ checkpointOnClose: false });
      throw err;
    }
  }

  get open(): boolean {
    return this.driver.open;
  }

  close(options?: { checkpointOnClose?: boolean }): void {
    this.driver.close(options);
  }

  getCurrentFencingToken(): number {
    const row = this.driver
      .prepare<{ current_token: number }>(`SELECT current_token FROM fencing_state WHERE singleton = 1`)
      .get();
    return row?.current_token ?? 0;
  }

  allocateFencingToken(): FencingAllocation {
    return this.driver.transactionImmediate(() => {
      const nowIso = new Date().toISOString();
      const row = this.driver
        .prepare<{ current_token: number; updated_at: string }>(
          `UPDATE fencing_state
           SET current_token = current_token + 1, updated_at = ?
           WHERE singleton = 1
           RETURNING current_token, updated_at`,
        )
        .get(nowIso);
      if (!row) {
        throw new PersistenceError("INTEGRITY_FAILED", "fencing_state singleton row is missing");
      }
      return { token: row.current_token, updatedAt: row.updated_at };
    });
  }

  beginOperationIntent(input: BeginOperationIntentInput): BeginOperationIntentResult {
    const product = validateProduct(input.product);
    if (typeof input.tool !== "string" || !input.tool.trim()) {
      throw new PersistenceError("INVALID_STATE_TRANSITION", "Operation tool name must be a non-empty string");
    }
    if (typeof input.summary !== "string") {
      throw new PersistenceError("INVALID_STATE_TRANSITION", "Operation summary must be a string");
    }

    // Sanitize all user/SDK data BEFORE acquiring the short BEGIN IMMEDIATE write lock.
    const safeTool = sanitizeText(input.tool);
    const safeSummary = sanitizeText(input.summary);
    const safeRequest =
      input.requestPayload !== undefined ? sanitizeJsonValue(input.requestPayload) : null;

    const sanitizedSnapshots: Array<{
      entity: string;
      resourceName: string;
      valuesJson: string;
      containsRedacted: boolean;
    }> = [];
    for (const snap of input.snapshots ?? []) {
      const safeEntity = sanitizeText(snap.entity);
      const safeResourceName = sanitizeText(snap.resourceName);
      const safeValues = sanitizeSnapshotValues(snap.values);
      sanitizedSnapshots.push({
        entity: safeEntity.value,
        resourceName: safeResourceName.value,
        valuesJson: safeValues.json,
        containsRedacted: safeEntity.redacted || safeResourceName.redacted || safeValues.containsRedacted,
      });
    }

    const opId = input.opId !== undefined ? validateSafeIdentifier("opId", input.opId) : randomUUID();
    const idempotencyKey =
      input.idempotencyKey !== undefined
        ? validateSafeIdentifier("idempotencyKey", input.idempotencyKey)
        : null;
    const normalizedSteps = validateAndNormalizeSteps(input.steps, safeTool.value);
    const anyRedacted =
      safeTool.redacted ||
      safeSummary.redacted ||
      Boolean(safeRequest?.redacted) ||
      sanitizedSnapshots.some((s) => s.containsRedacted);

    return this.driver.transactionImmediate(() => {
      const nowIso = new Date().toISOString();

      const existingById = this.driver
        .prepare<{ op_id: string }>(`SELECT op_id FROM operations WHERE op_id = ?`)
        .get(opId);
      if (existingById) {
        throw new PersistenceError("DUPLICATE_OPERATION", `Operation "${opId}" already exists`, {
          details: { opId },
        });
      }

      if (idempotencyKey !== null) {
        const existingByKey = this.driver
          .prepare<{ op_id: string }>(
            `SELECT op_id FROM operations WHERE account = ? AND idempotency_key = ?`,
          )
          .get(this.alias, idempotencyKey);
        if (existingByKey) {
          throw new PersistenceError(
            "DUPLICATE_OPERATION",
            `Operation with idempotencyKey already exists (opId=${existingByKey.op_id})`,
            { details: { existingOpId: existingByKey.op_id } },
          );
        }
      }

      const fencingRow = this.driver
        .prepare<{ current_token: number; updated_at: string }>(
          `UPDATE fencing_state
           SET current_token = current_token + 1, updated_at = ?
           WHERE singleton = 1
           RETURNING current_token, updated_at`,
        )
        .get(nowIso);
      if (!fencingRow) {
        throw new PersistenceError("INTEGRITY_FAILED", "fencing_state singleton row is missing");
      }

      this.driver
        .prepare(
          `INSERT INTO operations (
             op_id, account, product, tool, summary, state,
             fencing_token, version, idempotency_key,
             request_payload_json, result_payload_json, error_json,
             redacted, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, 'INTENT_RECORDED', ?, 1, ?, ?, NULL, NULL, ?, ?, ?)`,
        )
        .run(
          opId,
          this.alias,
          product,
          safeTool.value,
          safeSummary.value,
          fencingRow.current_token,
          idempotencyKey,
          safeRequest ? safeRequest.json : null,
          anyRedacted ? 1 : 0,
          nowIso,
          nowIso,
        );

      this.driver
        .prepare(
          `INSERT INTO operation_events (
             op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at
           ) VALUES (?, ?, NULL, 'INTENT_RECORDED', 'INTENT_RECORDED', NULL, ?)`,
        )
        .run(opId, fencingRow.current_token, nowIso);

      const insertSnapshot = this.driver.prepare(
        `INSERT INTO snapshots (
           op_id, entity, resource_name, values_json, contains_redacted, created_at
         ) VALUES (?, ?, ?, ?, ?, ?)`,
      );
      for (const snap of sanitizedSnapshots) {
        insertSnapshot.run(
          opId,
          snap.entity,
          snap.resourceName,
          snap.valuesJson,
          snap.containsRedacted ? 1 : 0,
          nowIso,
        );
      }

      const insertStep = this.driver.prepare(
        `INSERT INTO operation_steps (
           op_id, step_index, step_name, step_state, attempt_count,
           fencing_token, version, provider_request_id, artifact_json,
           error_json, redacted, claimed_at, created_at, updated_at
         ) VALUES (?, ?, ?, 'PENDING', 0, ?, 1, NULL, NULL, NULL, 0, NULL, ?, ?)`,
      );
      for (const step of normalizedSteps) {
        insertStep.run(opId, step.stepIndex, step.stepName, fencingRow.current_token, nowIso, nowIso);
      }

      const opRow = this.driver
        .prepare<RawOperationRow>(`SELECT * FROM operations WHERE op_id = ?`)
        .get(opId);
      if (!opRow) {
        throw new PersistenceError("INTEGRITY_FAILED", `Inserted operation "${opId}" could not be reloaded`);
      }

      const snapshotRows = this.driver
        .prepare<RawSnapshotRow>(`SELECT * FROM snapshots WHERE op_id = ? ORDER BY snapshot_id ASC`)
        .all(opId);
      const stepRows = this.driver
        .prepare<RawStepRow>(`SELECT * FROM operation_steps WHERE op_id = ? ORDER BY step_index ASC`)
        .all(opId);

      return {
        operation: mapOperationRow(opRow),
        fencing: { token: fencingRow.current_token, updatedAt: fencingRow.updated_at },
        snapshots: snapshotRows.map(mapSnapshotRow),
        steps: stepRows.map(mapStepRow),
      };
    });
  }

  transitionOperation(input: TransitionOperationInput): OperationRecord {
    // Sanitize all payloads/errors BEFORE entering BEGIN IMMEDIATE.
    const safeResult =
      input.resultPayload !== undefined ? sanitizeJsonValue(input.resultPayload) : null;
    const safeError = input.error !== undefined ? sanitizeErrorRecord(input.error) : null;
    const safeDetail = input.detail !== undefined ? sanitizeJsonValue(input.detail) : null;
    const eventType = input.eventType ? sanitizeText(input.eventType).value : `STATE_${input.toState}`;
    const anyRedacted = Boolean(safeResult?.redacted) || Boolean(safeError?.redacted) || Boolean(safeDetail?.redacted);

    return this.driver.transactionImmediate(() => {
      const current = this.driver
        .prepare<RawOperationRow>(`SELECT * FROM operations WHERE op_id = ?`)
        .get(input.opId);
      if (!current) {
        throw new PersistenceError("NOT_FOUND", `Operation "${input.opId}" not found`, {
          details: { opId: input.opId },
        });
      }
      if (isTerminalOperationState(current.state)) {
        throw new PersistenceError(
          "TERMINAL_IMMUTABLE",
          `Operation "${input.opId}" is already in terminal state "${current.state}"`,
          { details: { opId: input.opId, currentState: current.state } },
        );
      }
      if (current.fencing_token !== input.fencingToken) {
        throw new PersistenceError(
          "FENCING_STALE",
          `Stale fencing token for operation "${input.opId}": expected ${current.fencing_token}, received ${input.fencingToken}`,
          { details: { opId: input.opId, currentFencingToken: current.fencing_token } },
        );
      }
      if (current.version !== input.expectedVersion) {
        throw new PersistenceError(
          "CAS_CONFLICT",
          `CAS version conflict for operation "${input.opId}": expected ${current.version}, received ${input.expectedVersion}`,
          { details: { opId: input.opId, currentVersion: current.version } },
        );
      }
      const allowed = ALLOWED_STATE_TRANSITIONS[current.state];
      if (!allowed.includes(input.toState)) {
        throw new PersistenceError(
          "INVALID_STATE_TRANSITION",
          `Illegal state transition for operation "${input.opId}": ${current.state} -> ${input.toState}`,
          { details: { opId: input.opId, fromState: current.state, toState: input.toState } },
        );
      }

      const nowIso = new Date().toISOString();
      const updateInfo = this.driver
        .prepare(
          `UPDATE operations
           SET state = ?,
               version = version + 1,
               result_payload_json = COALESCE(?, result_payload_json),
               error_json = COALESCE(?, error_json),
               redacted = CASE WHEN redacted = 1 OR ? = 1 THEN 1 ELSE 0 END,
               updated_at = ?
           WHERE op_id = ? AND fencing_token = ? AND version = ?`,
        )
        .run(
          input.toState,
          safeResult ? safeResult.json : null,
          safeError ? safeError.json : null,
          anyRedacted ? 1 : 0,
          nowIso,
          input.opId,
          input.fencingToken,
          input.expectedVersion,
        );

      if (updateInfo.changes !== 1) {
        throw new PersistenceError(
          "CAS_CONFLICT",
          `CAS update affected ${updateInfo.changes} rows for operation "${input.opId}"`,
          { details: { opId: input.opId } },
        );
      }

      this.driver
        .prepare(
          `INSERT INTO operation_events (
             op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          input.opId,
          input.fencingToken,
          current.state,
          input.toState,
          eventType,
          safeDetail ? safeDetail.json : null,
          nowIso,
        );

      const updated = this.driver
        .prepare<RawOperationRow>(`SELECT * FROM operations WHERE op_id = ?`)
        .get(input.opId);
      if (!updated) {
        throw new PersistenceError("INTEGRITY_FAILED", `Updated operation "${input.opId}" could not be reloaded`);
      }
      return mapOperationRow(updated);
    });
  }

  recordSnapshot(input: RecordSnapshotInput): { snapshot: SnapshotRecord; operation: OperationRecord } {
    const safeEntity = sanitizeText(input.entity);
    const safeResourceName = sanitizeText(input.resourceName);
    const safeValues = sanitizeSnapshotValues(input.values);
    const containsRedacted = safeEntity.redacted || safeResourceName.redacted || safeValues.containsRedacted;

    return this.driver.transactionImmediate(() => {
      const current = this.driver
        .prepare<RawOperationRow>(`SELECT * FROM operations WHERE op_id = ?`)
        .get(input.opId);
      if (!current) {
        throw new PersistenceError("NOT_FOUND", `Operation "${input.opId}" not found`);
      }
      if (isTerminalOperationState(current.state)) {
        throw new PersistenceError(
          "TERMINAL_IMMUTABLE",
          `Cannot attach snapshot to terminal operation "${input.opId}" (${current.state})`,
        );
      }
      if (current.fencing_token !== input.fencingToken) {
        throw new PersistenceError(
          "FENCING_STALE",
          `Stale fencing token for snapshot on "${input.opId}": expected ${current.fencing_token}, received ${input.fencingToken}`,
        );
      }
      if (current.version !== input.expectedVersion) {
        throw new PersistenceError(
          "CAS_CONFLICT",
          `CAS version conflict for snapshot on "${input.opId}": expected ${current.version}, received ${input.expectedVersion}`,
        );
      }

      const nowIso = new Date().toISOString();
      const cas = this.driver
        .prepare(
          `UPDATE operations
           SET version = version + 1,
               redacted = CASE WHEN redacted = 1 OR ? = 1 THEN 1 ELSE 0 END,
               updated_at = ?
           WHERE op_id = ? AND fencing_token = ? AND version = ?`,
        )
        .run(containsRedacted ? 1 : 0, nowIso, input.opId, input.fencingToken, input.expectedVersion);

      if (cas.changes !== 1) {
        throw new PersistenceError("CAS_CONFLICT", `CAS snapshot bump failed for "${input.opId}"`);
      }

      const snapRun = this.driver
        .prepare(
          `INSERT INTO snapshots (
             op_id, entity, resource_name, values_json, contains_redacted, created_at
           ) VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .run(
          input.opId,
          safeEntity.value,
          safeResourceName.value,
          safeValues.json,
          containsRedacted ? 1 : 0,
          nowIso,
        );

      this.driver
        .prepare(
          `INSERT INTO operation_events (
             op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at
           ) VALUES (?, ?, ?, ?, 'SNAPSHOT_RECORDED', ?, ?)`,
        )
        .run(
          input.opId,
          input.fencingToken,
          current.state,
          current.state,
          JSON.stringify({ entity: safeEntity.value, resourceName: safeResourceName.value, containsRedacted }),
          nowIso,
        );

      const snapshotRow = this.driver
        .prepare<RawSnapshotRow>(`SELECT * FROM snapshots WHERE snapshot_id = ?`)
        .get(Number(snapRun.lastInsertRowid));
      const updatedOp = this.driver
        .prepare<RawOperationRow>(`SELECT * FROM operations WHERE op_id = ?`)
        .get(input.opId);
      if (!snapshotRow || !updatedOp) {
        throw new PersistenceError("INTEGRITY_FAILED", "Failed to reload snapshot or operation after insert");
      }
      return {
        snapshot: mapSnapshotRow(snapshotRow),
        operation: mapOperationRow(updatedOp),
      };
    });
  }

  getOperation(opId: string): OperationRecord | undefined {
    const row = this.driver
      .prepare<RawOperationRow>(`SELECT * FROM operations WHERE op_id = ?`)
      .get(opId);
    return row ? mapOperationRow(row) : undefined;
  }

  getOperationByIdempotencyKey(idempotencyKey: string): OperationRecord | undefined {
    const safeKey = validateSafeIdentifier("idempotencyKey", idempotencyKey);
    const row = this.driver
      .prepare<RawOperationRow>(
        `SELECT * FROM operations WHERE account = ? AND idempotency_key = ?`,
      )
      .get(this.alias, safeKey);
    return row ? mapOperationRow(row) : undefined;
  }

  listOperations(options?: ListOperationsOptions): OperationRecord[] {
    const rawLimit = options?.limit;
    const limit =
      typeof rawLimit === "number" && Number.isFinite(rawLimit)
        ? Math.max(1, Math.min(Math.floor(rawLimit), 10_000))
        : 50;
    if (options?.states && options.states.length > 0) {
      const placeholders = options.states.map(() => "?").join(", ");
      const rows = this.driver
        .prepare<RawOperationRow>(
          `SELECT * FROM operations
           WHERE account = ? AND state IN (${placeholders})
           ORDER BY created_at DESC, op_id DESC
           LIMIT ?`,
        )
        .all(this.alias, ...options.states, limit);
      return rows.map(mapOperationRow);
    }
    const rows = this.driver
      .prepare<RawOperationRow>(
        `SELECT * FROM operations
         WHERE account = ?
         ORDER BY created_at DESC, op_id DESC
         LIMIT ?`,
      )
      .all(this.alias, limit);
    return rows.map(mapOperationRow);
  }

  listInFlightOperations(): OperationRecord[] {
    const placeholders = NON_TERMINAL_OPERATION_STATES.map(() => "?").join(", ");
    const rows = this.driver
      .prepare<RawOperationRow>(
        `SELECT * FROM operations
         WHERE account = ? AND state IN (${placeholders})
         ORDER BY created_at ASC, fencing_token ASC`,
      )
      .all(this.alias, ...NON_TERMINAL_OPERATION_STATES);
    return rows.map(mapOperationRow);
  }

  listOperationEvents(opId: string): OperationEventRecord[] {
    const rows = this.driver
      .prepare<RawEventRow>(`SELECT * FROM operation_events WHERE op_id = ? ORDER BY event_id ASC`)
      .all(opId);
    return rows.map(mapEventRow);
  }

  getSnapshots(opId: string): SnapshotRecord[] {
    const rows = this.driver
      .prepare<RawSnapshotRow>(`SELECT * FROM snapshots WHERE op_id = ? ORDER BY snapshot_id ASC`)
      .all(opId);
    return rows.map(mapSnapshotRow);
  }

  listOperationSteps(opId: string): OperationStepRecord[] {
    const rows = this.driver
      .prepare<RawStepRow>(`SELECT * FROM operation_steps WHERE op_id = ? ORDER BY step_index ASC`)
      .all(opId);
    return rows.map(mapStepRow);
  }

  /**
   * Atomically claims a single mutation attempt for a specific step inside BEGIN IMMEDIATE.
   * Guarantees attempt_count transitions 0 -> 1 at most once, and prior steps are APPLIED.
   */
  claimStepAttempt(input: ClaimStepAttemptInput): ClaimStepAttemptResult {
    return this.driver.transactionImmediate(() => {
      const current = this.driver
        .prepare<RawOperationRow>(`SELECT * FROM operations WHERE op_id = ?`)
        .get(input.opId);
      if (!current) {
        throw new PersistenceError("NOT_FOUND", `Operation "${input.opId}" not found`);
      }
      if (isTerminalOperationState(current.state)) {
        throw new PersistenceError(
          "TERMINAL_IMMUTABLE",
          `Cannot claim step for terminal operation "${input.opId}" (${current.state})`,
        );
      }
      if (current.fencing_token !== input.fencingToken) {
        throw new PersistenceError(
          "FENCING_STALE",
          `Stale fencing token when claiming step ${input.stepIndex} of "${input.opId}"`,
        );
      }
      if (current.version !== input.expectedOperationVersion) {
        throw new PersistenceError(
          "CAS_CONFLICT",
          `CAS version conflict when claiming step ${input.stepIndex} of "${input.opId}": expected ${current.version}, received ${input.expectedOperationVersion}`,
        );
      }
      if (current.state !== "INTENT_RECORDED" && current.state !== "PARTIAL_STEP") {
        throw new PersistenceError(
          "INVALID_STATE_TRANSITION",
          `Cannot claim step while operation "${input.opId}" is in state "${current.state}"`,
        );
      }

      const allSteps = this.driver
        .prepare<RawStepRow>(`SELECT * FROM operation_steps WHERE op_id = ? ORDER BY step_index ASC`)
        .all(input.opId);
      const targetStep = allSteps.find((s) => s.step_index === input.stepIndex);
      if (!targetStep) {
        throw new PersistenceError(
          "NOT_FOUND",
          `Step ${input.stepIndex} not found for operation "${input.opId}"`,
        );
      }
      for (const prior of allSteps) {
        if (prior.step_index < input.stepIndex && prior.step_state !== "APPLIED") {
          throw new PersistenceError(
            "INVALID_STATE_TRANSITION",
            `Cannot claim step ${input.stepIndex} of "${input.opId}": prior step ${prior.step_index} is "${prior.step_state}" (must be APPLIED)`,
          );
        }
      }
      if (isTerminalStepState(targetStep.step_state)) {
        throw new PersistenceError(
          "STEP_TERMINAL_IMMUTABLE",
          `Step ${input.stepIndex} of "${input.opId}" is already terminal (${targetStep.step_state})`,
        );
      }
      if (targetStep.fencing_token !== input.fencingToken) {
        throw new PersistenceError(
          "FENCING_STALE",
          `Stale fencing token on step ${input.stepIndex} of "${input.opId}"`,
        );
      }
      if (targetStep.attempt_count !== 0 || targetStep.step_state !== "PENDING") {
        throw new PersistenceError(
          "STEP_ALREADY_ATTEMPTED",
          `Step ${input.stepIndex} of "${input.opId}" has already been attempted (attempt_count=${targetStep.attempt_count}, state=${targetStep.step_state})`,
        );
      }

      const nowIso = new Date().toISOString();
      const stepClaim = this.driver
        .prepare(
          `UPDATE operation_steps
           SET step_state = 'IN_FLIGHT',
               attempt_count = 1,
               version = version + 1,
               claimed_at = ?,
               updated_at = ?
           WHERE op_id = ?
             AND step_index = ?
             AND fencing_token = ?
             AND attempt_count = 0
             AND step_state = 'PENDING'`,
        )
        .run(nowIso, nowIso, input.opId, input.stepIndex, input.fencingToken);
      if (stepClaim.changes !== 1) {
        throw new PersistenceError(
          "STEP_ALREADY_ATTEMPTED",
          `Atomic step claim failed for step ${input.stepIndex} of "${input.opId}"`,
        );
      }

      const opUpdate = this.driver
        .prepare(
          `UPDATE operations
           SET state = 'IN_FLIGHT',
               version = version + 1,
               updated_at = ?
           WHERE op_id = ? AND fencing_token = ? AND version = ?`,
        )
        .run(nowIso, input.opId, input.fencingToken, input.expectedOperationVersion);
      if (opUpdate.changes !== 1) {
        throw new PersistenceError(
          "CAS_CONFLICT",
          `CAS update failed on operations when claiming step ${input.stepIndex} of "${input.opId}"`,
        );
      }

      this.driver
        .prepare(
          `INSERT INTO operation_events (
             op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at
           ) VALUES (?, ?, ?, 'IN_FLIGHT', 'STEP_CLAIMED', ?, ?)`,
        )
        .run(
          input.opId,
          input.fencingToken,
          current.state,
          JSON.stringify({ stepIndex: input.stepIndex, stepName: targetStep.step_name }),
          nowIso,
        );

      const updatedOp = this.driver
        .prepare<RawOperationRow>(`SELECT * FROM operations WHERE op_id = ?`)
        .get(input.opId);
      const updatedStep = this.driver
        .prepare<RawStepRow>(`SELECT * FROM operation_steps WHERE op_id = ? AND step_index = ?`)
        .get(input.opId, input.stepIndex);
      if (!updatedOp || !updatedStep) {
        throw new PersistenceError("INTEGRITY_FAILED", "Failed to reload claimed operation or step");
      }
      return { operation: mapOperationRow(updatedOp), step: mapStepRow(updatedStep) };
    });
  }

  /**
   * Persists the outcome, redacted artifact, and provider request ID of an IN_FLIGHT step using CAS.
   * Advances operation state truthfully (including PARTIAL_STEP and terminal PARTIAL_APPLIED).
   */
  completeStepAttempt(input: CompleteStepAttemptInput): CompleteStepAttemptResult {
    const safeProviderReqId =
      input.providerRequestId !== undefined
        ? validateSafeIdentifier("providerRequestId", input.providerRequestId)
        : null;
    const safeArtifact = input.artifact !== undefined ? sanitizeJsonValue(input.artifact) : null;
    const safeResult =
      input.resultPayload !== undefined ? sanitizeJsonValue(input.resultPayload) : null;
    const safeError = input.error !== undefined ? sanitizeErrorRecord(input.error) : null;
    const stepRedacted = Boolean(safeArtifact?.redacted) || Boolean(safeError?.redacted);
    const opRedacted = stepRedacted || Boolean(safeResult?.redacted);

    return this.driver.transactionImmediate(() => {
      const current = this.driver
        .prepare<RawOperationRow>(`SELECT * FROM operations WHERE op_id = ?`)
        .get(input.opId);
      if (!current) {
        throw new PersistenceError("NOT_FOUND", `Operation "${input.opId}" not found`);
      }
      if (isTerminalOperationState(current.state)) {
        throw new PersistenceError(
          "TERMINAL_IMMUTABLE",
          `Cannot complete step for terminal operation "${input.opId}" (${current.state})`,
        );
      }
      if (current.fencing_token !== input.fencingToken) {
        throw new PersistenceError(
          "FENCING_STALE",
          `Stale fencing token when completing step ${input.stepIndex} of "${input.opId}"`,
        );
      }
      if (current.version !== input.expectedOperationVersion) {
        throw new PersistenceError(
          "CAS_CONFLICT",
          `CAS version conflict on operation "${input.opId}": expected ${current.version}, received ${input.expectedOperationVersion}`,
        );
      }

      const allSteps = this.driver
        .prepare<RawStepRow>(`SELECT * FROM operation_steps WHERE op_id = ? ORDER BY step_index ASC`)
        .all(input.opId);
      const targetStep = allSteps.find((s) => s.step_index === input.stepIndex);
      if (!targetStep) {
        throw new PersistenceError(
          "NOT_FOUND",
          `Step ${input.stepIndex} not found for operation "${input.opId}"`,
        );
      }
      if (isTerminalStepState(targetStep.step_state)) {
        throw new PersistenceError(
          "STEP_TERMINAL_IMMUTABLE",
          `Step ${input.stepIndex} of "${input.opId}" is already terminal (${targetStep.step_state})`,
        );
      }
      if (targetStep.step_state !== "IN_FLIGHT" || targetStep.attempt_count !== 1) {
        throw new PersistenceError(
          "INVALID_STATE_TRANSITION",
          `Step ${input.stepIndex} of "${input.opId}" must be IN_FLIGHT (attempt_count=1) to complete, got state=${targetStep.step_state}, attempt_count=${targetStep.attempt_count}`,
        );
      }
      if (targetStep.version !== input.expectedStepVersion) {
        throw new PersistenceError(
          "CAS_CONFLICT",
          `CAS version conflict on step ${input.stepIndex} of "${input.opId}": expected ${targetStep.version}, received ${input.expectedStepVersion}`,
        );
      }

      const hasPriorAppliedStep = allSteps.some(
        (s) => s.step_index < input.stepIndex && s.step_state === "APPLIED",
      );
      const hasRemainingSteps = allSteps.some((s) => s.step_index > input.stepIndex);
      if (input.isFinalStep !== !hasRemainingSteps) {
        throw new PersistenceError(
          "INVALID_STATE_TRANSITION",
          `isFinalStep (${String(input.isFinalStep)}) disagrees with persisted step layout for step ${input.stepIndex} of "${input.opId}" (hasRemainingSteps=${String(hasRemainingSteps)})`,
        );
      }

      let nextOpState: OperationState;
      if (input.stepOutcome === "APPLIED") {
        nextOpState = !hasRemainingSteps ? "APPLIED" : "PARTIAL_STEP";
      } else if (input.stepOutcome === "NOT_APPLIED") {
        nextOpState = hasPriorAppliedStep ? "PARTIAL_APPLIED" : "NOT_APPLIED";
      } else {
        nextOpState = "OUTCOME_UNKNOWN";
      }

      const nowIso = new Date().toISOString();
      const stepUpdate = this.driver
        .prepare(
          `UPDATE operation_steps
           SET step_state = ?,
               version = version + 1,
               provider_request_id = COALESCE(?, provider_request_id),
               artifact_json = COALESCE(?, artifact_json),
               error_json = COALESCE(?, error_json),
               redacted = CASE WHEN redacted = 1 OR ? = 1 THEN 1 ELSE 0 END,
               updated_at = ?
           WHERE op_id = ?
             AND step_index = ?
             AND fencing_token = ?
             AND version = ?
             AND step_state = 'IN_FLIGHT'`,
        )
        .run(
          input.stepOutcome,
          safeProviderReqId,
          safeArtifact ? safeArtifact.json : null,
          safeError ? safeError.json : null,
          stepRedacted ? 1 : 0,
          nowIso,
          input.opId,
          input.stepIndex,
          input.fencingToken,
          input.expectedStepVersion,
        );
      if (stepUpdate.changes !== 1) {
        throw new PersistenceError(
          "CAS_CONFLICT",
          `CAS update failed on step ${input.stepIndex} of "${input.opId}"`,
        );
      }

      const opUpdate = this.driver
        .prepare(
          `UPDATE operations
           SET state = ?,
               version = version + 1,
               provider_request_id = COALESCE(?, provider_request_id),
               result_payload_json = COALESCE(?, result_payload_json),
               error_json = COALESCE(?, error_json),
               redacted = CASE WHEN redacted = 1 OR ? = 1 THEN 1 ELSE 0 END,
               updated_at = ?
           WHERE op_id = ? AND fencing_token = ? AND version = ?`,
        )
        .run(
          nextOpState,
          safeProviderReqId,
          safeResult ? safeResult.json : null,
          safeError ? safeError.json : null,
          opRedacted ? 1 : 0,
          nowIso,
          input.opId,
          input.fencingToken,
          input.expectedOperationVersion,
        );
      if (opUpdate.changes !== 1) {
        throw new PersistenceError(
          "CAS_CONFLICT",
          `CAS update failed on operation "${input.opId}" when completing step ${input.stepIndex}`,
        );
      }

      this.driver
        .prepare(
          `INSERT INTO operation_events (
             op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          input.opId,
          input.fencingToken,
          current.state,
          nextOpState,
          `STEP_${input.stepOutcome}`,
          JSON.stringify({
            stepIndex: input.stepIndex,
            stepName: targetStep.step_name,
            hasArtifact: safeArtifact !== null,
            providerRequestId: safeProviderReqId,
          }),
          nowIso,
        );

      const updatedOp = this.driver
        .prepare<RawOperationRow>(`SELECT * FROM operations WHERE op_id = ?`)
        .get(input.opId);
      const updatedSteps = this.driver
        .prepare<RawStepRow>(`SELECT * FROM operation_steps WHERE op_id = ? ORDER BY step_index ASC`)
        .all(input.opId);
      const updatedTarget = updatedSteps.find((s) => s.step_index === input.stepIndex);
      if (!updatedOp || !updatedTarget) {
        throw new PersistenceError("INTEGRITY_FAILED", "Failed to reload completed operation or step");
      }
      return {
        operation: mapOperationRow(updatedOp),
        step: mapStepRow(updatedTarget),
        steps: updatedSteps.map(mapStepRow),
      };
    });
  }

  /**
   * Transitions a crashed IN_FLIGHT operation (and any IN_FLIGHT step) to OUTCOME_UNKNOWN via CAS.
   * Never resets attempt_count and never re-enables a step for another mutation attempt.
   */
  markCrashedInFlightAsUnknown(input: MarkCrashedInFlightInput): MarkCrashedInFlightResult {
    const safeReason = sanitizeText(input.reason);
    const safeErr = sanitizeErrorRecord(new Error(safeReason.value));

    return this.driver.transactionImmediate(() => {
      const current = this.driver
        .prepare<RawOperationRow>(`SELECT * FROM operations WHERE op_id = ?`)
        .get(input.opId);
      if (!current) {
        throw new PersistenceError("NOT_FOUND", `Operation "${input.opId}" not found`);
      }
      if (isTerminalOperationState(current.state)) {
        throw new PersistenceError(
          "TERMINAL_IMMUTABLE",
          `Cannot mark terminal operation "${input.opId}" (${current.state}) as OUTCOME_UNKNOWN`,
        );
      }
      if (current.fencing_token !== input.fencingToken) {
        throw new PersistenceError(
          "FENCING_STALE",
          `Stale fencing token when recovering "${input.opId}"`,
        );
      }
      if (current.version !== input.expectedOperationVersion) {
        throw new PersistenceError(
          "CAS_CONFLICT",
          `CAS version conflict when recovering "${input.opId}": expected ${current.version}, received ${input.expectedOperationVersion}`,
        );
      }
      if (current.state !== "IN_FLIGHT") {
        throw new PersistenceError(
          "INVALID_STATE_TRANSITION",
          `Only IN_FLIGHT operations can be marked crashed as OUTCOME_UNKNOWN (got "${current.state}")`,
        );
      }

      const nowIso = new Date().toISOString();
      const inFlightSteps = this.driver
        .prepare<RawStepRow>(
          `SELECT * FROM operation_steps WHERE op_id = ? AND step_state = 'IN_FLIGHT' ORDER BY step_index ASC`,
        )
        .all(input.opId);

      const updateStep = this.driver.prepare(
        `UPDATE operation_steps
         SET step_state = 'OUTCOME_UNKNOWN',
             version = version + 1,
             error_json = COALESCE(error_json, ?),
             redacted = CASE WHEN redacted = 1 OR ? = 1 THEN 1 ELSE 0 END,
             updated_at = ?
         WHERE op_id = ? AND step_index = ? AND fencing_token = ? AND step_state = 'IN_FLIGHT'`,
      );
      for (const s of inFlightSteps) {
        updateStep.run(
          safeErr.json,
          safeErr.redacted ? 1 : 0,
          nowIso,
          input.opId,
          s.step_index,
          input.fencingToken,
        );
      }

      const opUpdate = this.driver
        .prepare(
          `UPDATE operations
           SET state = 'OUTCOME_UNKNOWN',
               version = version + 1,
               error_json = COALESCE(error_json, ?),
               redacted = CASE WHEN redacted = 1 OR ? = 1 THEN 1 ELSE 0 END,
               updated_at = ?
           WHERE op_id = ? AND fencing_token = ? AND version = ?`,
        )
        .run(
          safeErr.json,
          safeErr.redacted ? 1 : 0,
          nowIso,
          input.opId,
          input.fencingToken,
          input.expectedOperationVersion,
        );
      if (opUpdate.changes !== 1) {
        throw new PersistenceError(
          "CAS_CONFLICT",
          `CAS recovery update failed for operation "${input.opId}"`,
        );
      }

      this.driver
        .prepare(
          `INSERT INTO operation_events (
             op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at
           ) VALUES (?, ?, 'IN_FLIGHT', 'OUTCOME_UNKNOWN', 'CRASH_RECOVERY_OUTCOME_UNKNOWN', ?, ?)`,
        )
        .run(
          input.opId,
          input.fencingToken,
          JSON.stringify({
            reason: safeReason.value,
            recoveredStepIndices: inFlightSteps.map((s) => s.step_index),
          }),
          nowIso,
        );

      const updatedOp = this.driver
        .prepare<RawOperationRow>(`SELECT * FROM operations WHERE op_id = ?`)
        .get(input.opId);
      const allSteps = this.driver
        .prepare<RawStepRow>(`SELECT * FROM operation_steps WHERE op_id = ? ORDER BY step_index ASC`)
        .all(input.opId);
      if (!updatedOp) {
        throw new PersistenceError("INTEGRITY_FAILED", `Failed to reload recovered operation "${input.opId}"`);
      }
      return {
        operation: mapOperationRow(updatedOp),
        steps: allSteps.map(mapStepRow),
      };
    });
  }

  inspectRecoveryState(): RecoveryInspection {
    const quickRows = this.driver.pragma<Array<{ quick_check?: string }>>("quick_check");
    const integrityOk =
      Array.isArray(quickRows) && quickRows.length === 1 && quickRows[0]?.quick_check === "ok";
    const quickCheck = integrityOk
      ? "ok"
      : Array.isArray(quickRows)
        ? quickRows.map((r) => String(r?.quick_check ?? "unknown")).join("; ")
        : String(quickRows);
    const inFlightOperations = this.listInFlightOperations();
    const stepsByOpId: Record<string, readonly OperationStepRecord[]> = {};
    for (const op of inFlightOperations) {
      stepsByOpId[op.opId] = this.listOperationSteps(op.opId);
    }
    return {
      dbPath: this.dbPath,
      integrityOk,
      quickCheck,
      schemaVersion: getSchemaVersion(this.driver),
      currentFencingToken: this.getCurrentFencingToken(),
      inFlightOperations,
      stepsByOpId,
    };
  }

  /**
   * Non-destructive, idempotent import of legacy `<alias>.jsonl` changelog records.
   * Never modifies, truncates, or deletes the source JSONL file.
   */
  importLegacyJsonl(jsonlPath: string): LegacyImportSummary {
    const rawBuffer = readFileSync(jsonlPath);
    const sourceSha256 = createHash("sha256").update(rawBuffer).digest("hex");
    const rawLines = rawBuffer.toString("utf8").split(/\r?\n/);

    interface PreparedLegacyRow {
      opId: string;
      account: string;
      product: OperationProduct;
      tool: string;
      summary: string;
      requestPayloadJson: string;
      errorJson: string | null;
      redacted: boolean;
      createdAt: string;
      snapshots: Array<{
        entity: string;
        resourceName: string;
        valuesJson: string;
        containsRedacted: boolean;
      }>;
    }

    const prepared: PreparedLegacyRow[] = [];
    const malformedLineNumbers: number[] = [];
    let totalLines = 0;

    for (let i = 0; i < rawLines.length; i++) {
      const trimmed = rawLines[i].trim();
      if (!trimmed) continue;
      totalLines++;
      const lineNumber = i + 1;

      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        malformedLineNumbers.push(lineNumber);
        continue;
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        malformedLineNumbers.push(lineNumber);
        continue;
      }

      const obj = parsed as Record<string, unknown>;
      const rawId = typeof obj.id === "string" && obj.id ? obj.id : `line-${lineNumber}`;
      const normalizedAt = normalizeLegacyTimestamp(obj.at);
      const rawAt = normalizedAt.value;
      const rawProduct: OperationProduct =
        obj.product === "ads" || obj.product === "gtm" || obj.product === "ga4" ? obj.product : "ads";
      const rawTool = typeof obj.tool === "string" && obj.tool.trim() ? obj.tool : "legacy_unknown_tool";
      const rawSummary = typeof obj.summary === "string" ? obj.summary : "";

      const opDigest = createHash("sha256")
        .update(`${this.alias}:${lineNumber}:${rawId}:${rawAt}`)
        .digest("hex")
        .slice(0, 24);
      const opId = `legacy:${opDigest}`;

      const safeTool = sanitizeText(rawTool);
      const safeSummary = sanitizeText(rawSummary);
      const safeEntry = sanitizeJsonValue(obj);
      const safeSnapshotErr =
        typeof obj.snapshotError === "string" && obj.snapshotError.length > 0
          ? sanitizeErrorRecord(new Error(obj.snapshotError))
          : null;

      const legacySnapshots: PreparedLegacyRow["snapshots"] = [];
      if (Array.isArray(obj.before)) {
        for (const item of obj.before) {
          if (!item || typeof item !== "object" || Array.isArray(item)) continue;
          const s = item as Record<string, unknown>;
          const entity = typeof s.entity === "string" ? sanitizeText(s.entity) : { value: "unknown", redacted: false };
          const resourceName =
            typeof s.resource_name === "string"
              ? sanitizeText(s.resource_name)
              : { value: "unknown", redacted: false };
          const valuesObj =
            s.values && typeof s.values === "object" && !Array.isArray(s.values)
              ? (s.values as Record<string, unknown>)
              : {};
          const safeValues = sanitizeSnapshotValues(valuesObj);
          legacySnapshots.push({
            entity: entity.value,
            resourceName: resourceName.value,
            valuesJson: safeValues.json,
            containsRedacted: entity.redacted || resourceName.redacted || safeValues.containsRedacted,
          });
        }
      }

      const anyRedacted =
        normalizedAt.redacted ||
        safeTool.redacted ||
        safeSummary.redacted ||
        safeEntry.redacted ||
        Boolean(safeSnapshotErr?.redacted) ||
        legacySnapshots.some((s) => s.containsRedacted);

      prepared.push({
        opId,
        account: this.alias,
        product: rawProduct,
        tool: safeTool.value,
        summary: safeSummary.value,
        requestPayloadJson: safeEntry.json,
        errorJson: safeSnapshotErr ? safeSnapshotErr.json : null,
        redacted: anyRedacted,
        createdAt: rawAt,
        snapshots: legacySnapshots,
      });
    }

    let importedCount = 0;
    let alreadyImportedCount = 0;
    let redactedCount = 0;

    this.driver.transactionImmediate(() => {
      const insertOp = this.driver.prepare(
        `INSERT OR IGNORE INTO operations (
           op_id, account, product, tool, summary, state,
           fencing_token, version, idempotency_key,
           request_payload_json, result_payload_json, error_json,
           redacted, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, 'LEGACY_IMPORTED', 0, 1, NULL, ?, NULL, ?, ?, ?, ?)`,
      );
      const insertEvent = this.driver.prepare(
        `INSERT INTO operation_events (
           op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at
         ) VALUES (?, 0, NULL, 'LEGACY_IMPORTED', 'LEGACY_JSONL_IMPORT', ?, ?)`,
      );
      const insertSnap = this.driver.prepare(
        `INSERT INTO snapshots (
           op_id, entity, resource_name, values_json, contains_redacted, created_at
         ) VALUES (?, ?, ?, ?, ?, ?)`,
      );

      for (const row of prepared) {
        const res = insertOp.run(
          row.opId,
          row.account,
          row.product,
          row.tool,
          row.summary,
          row.requestPayloadJson,
          row.errorJson,
          row.redacted ? 1 : 0,
          row.createdAt,
          row.createdAt,
        );
        if (res.changes === 1) {
          importedCount++;
          if (row.redacted) redactedCount++;
          insertEvent.run(
            row.opId,
            JSON.stringify({ sourceSha256 }),
            row.createdAt,
          );
          for (const snap of row.snapshots) {
            insertSnap.run(
              row.opId,
              snap.entity,
              snap.resourceName,
              snap.valuesJson,
              snap.containsRedacted ? 1 : 0,
              row.createdAt,
            );
          }
        } else {
          alreadyImportedCount++;
        }
      }
    });

    return {
      sourcePath: jsonlPath,
      sourceSha256,
      totalLines,
      importedCount,
      alreadyImportedCount,
      skippedMalformedLines: malformedLineNumbers.length,
      malformedLineNumbers,
      redactedCount,
    };
  }

  /**
   * Online WAL-safe backup with post-backup `PRAGMA integrity_check` verification and atomic rename.
   */
  async backup(destinationPath: string): Promise<BackupResult> {
    const destDir = dirname(destinationPath);
    mkdirSync(destDir, { recursive: true, mode: 0o700 });
    applyPosixMode(destDir, 0o700);

    const tmpPath = `${destinationPath}.tmp.${process.pid}.${randomUUID().slice(0, 8)}`;
    try {
      await this.driver.backup(tmpPath);
      const check = verifyDatabaseFileReadonly(tmpPath);
      if (!check.integrityOk) {
        throw new PersistenceError(
          "BACKUP_FAILED",
          `Backup integrity_check failed for temporary backup ${tmpPath}`,
        );
      }
      applyPosixMode(tmpPath, 0o600);
      renameSync(tmpPath, destinationPath);
      applyPosixMode(destinationPath, 0o600);
      const sizeBytes = statSync(destinationPath).size;
      return {
        destinationPath,
        sizeBytes,
        integrityOk: true,
        createdAt: new Date().toISOString(),
      };
    } catch (err) {
      try {
        unlinkIfExists(tmpPath);
      } catch {
        // Best-effort temp cleanup.
      }
      if (err instanceof PersistenceError) throw err;
      throw new PersistenceError(
        "BACKUP_FAILED",
        `Failed to create verified backup at ${destinationPath}: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }
  }

  /**
   * Validated, rollback-safe restore from an online backup.
   * All active handles to `targetPath` must be closed prior to calling this method.
   */
  static async restoreFromBackup(backupPath: string, targetPath: string): Promise<RestoreResult> {
    if (!existsSync(backupPath)) {
      throw new PersistenceError("RESTORE_FAILED", `Backup file does not exist: ${backupPath}`);
    }
    if (resolve(backupPath) === resolve(targetPath)) {
      throw new PersistenceError(
        "RESTORE_FAILED",
        `Refusing to restore backup onto itself: ${backupPath}`,
      );
    }

    const sourceCheck = verifyDatabaseFileReadonly(backupPath);
    if (!sourceCheck.integrityOk) {
      throw new PersistenceError(
        "RESTORE_FAILED",
        `Refusing to restore corrupt backup (integrity_check failed): ${backupPath}`,
      );
    }
    if (sourceCheck.schemaVersion < 1 || sourceCheck.schemaVersion > CURRENT_SCHEMA_VERSION) {
      throw new PersistenceError(
        "RESTORE_FAILED",
        `Refusing to restore backup with incompatible schema version ${sourceCheck.schemaVersion}: ${backupPath}`,
      );
    }

    const targetDir = dirname(targetPath);
    mkdirSync(targetDir, { recursive: true, mode: 0o700 });
    applyPosixMode(targetDir, 0o700);

    let preRestoreBackupPath: string | null = null;
    if (existsSync(targetPath)) {
      preRestoreBackupPath = `${targetPath}.pre-restore.${process.pid}.${randomUUID().slice(0, 8)}.bak`;
      try {
        const existingDriver = new BetterSqlite3Driver({ filepath: targetPath, readonly: true, fileMustExist: true });
        try {
          await existingDriver.backup(preRestoreBackupPath);
        } finally {
          existingDriver.close({ checkpointOnClose: false });
        }
      } catch {
        // If existing target DB is corrupted, preserve raw bytes for forensics/rollback.
        copyFileSync(targetPath, preRestoreBackupPath);
      }
      applyPosixMode(preRestoreBackupPath, 0o600);
    }

    const tmpTarget = `${targetPath}.restore.tmp.${process.pid}.${randomUUID().slice(0, 8)}`;
    try {
      copyFileSync(backupPath, tmpTarget);
      applyPosixMode(tmpTarget, 0o600);

      // Clear stale WAL/SHM companions from the replaced database before atomic swap.
      unlinkIfExists(`${targetPath}-wal`);
      unlinkIfExists(`${targetPath}-shm`);

      renameSync(tmpTarget, targetPath);
      applyPosixMode(targetPath, 0o600);

      const postCheck = verifyDatabaseFileReadonly(targetPath);
      if (!postCheck.integrityOk || postCheck.schemaVersion !== sourceCheck.schemaVersion) {
        throw new PersistenceError("RESTORE_FAILED", `Post-restore verification failed for ${targetPath}`);
      }

      return {
        sourceBackupPath: backupPath,
        targetPath,
        preRestoreBackupPath,
        integrityOk: true,
        schemaVersion: postCheck.schemaVersion,
        restoredAt: new Date().toISOString(),
      };
    } catch (err) {
      try {
        unlinkIfExists(tmpTarget);
      } catch {
        // Ignore cleanup errors.
      }
      if (preRestoreBackupPath && existsSync(preRestoreBackupPath)) {
        try {
          unlinkIfExists(`${targetPath}-wal`);
          unlinkIfExists(`${targetPath}-shm`);
          copyFileSync(preRestoreBackupPath, targetPath);
          applyPosixMode(targetPath, 0o600);
        } catch {
          // Preserve original error if rollback also fails.
        }
      }
      if (err instanceof PersistenceError) throw err;
      throw new PersistenceError(
        "RESTORE_FAILED",
        `Failed to restore backup into ${targetPath}: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }
  }
}
