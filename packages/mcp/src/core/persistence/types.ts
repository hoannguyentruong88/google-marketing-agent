// Domain contracts, state machine rules, and error types for the P3.2.1 SQLite WAL persistence core.

export type OperationProduct = "ads" | "gtm" | "ga4";

export const NON_TERMINAL_OPERATION_STATES = [
  "INTENT_RECORDED",
  "IN_FLIGHT",
  "PARTIAL_STEP",
  "OUTCOME_UNKNOWN",
] as const;

export const TERMINAL_OPERATION_STATES = [
  "APPLIED",
  "NOT_APPLIED",
  "PARTIAL_APPLIED",
  "RECONCILED_APPLIED",
  "RECONCILED_NOT_APPLIED",
  "ROLLED_BACK",
  "ABANDONED",
  "LEGACY_IMPORTED",
] as const;

export type NonTerminalOperationState = (typeof NON_TERMINAL_OPERATION_STATES)[number];
export type TerminalOperationState = (typeof TERMINAL_OPERATION_STATES)[number];
export type OperationState = NonTerminalOperationState | TerminalOperationState;

export const TERMINAL_OPERATION_STATE_SET: ReadonlySet<string> = new Set(TERMINAL_OPERATION_STATES);

export function isTerminalOperationState(state: string): state is TerminalOperationState {
  return TERMINAL_OPERATION_STATE_SET.has(state);
}

export const ALLOWED_STATE_TRANSITIONS: Readonly<Record<OperationState, readonly OperationState[]>> = Object.freeze({
  INTENT_RECORDED: ["IN_FLIGHT", "NOT_APPLIED", "ABANDONED"],
  IN_FLIGHT: ["PARTIAL_STEP", "OUTCOME_UNKNOWN", "APPLIED", "NOT_APPLIED"],
  // Once a prior composite step succeeded (PARTIAL_STEP), the operation can never truthfully become NOT_APPLIED.
  PARTIAL_STEP: ["IN_FLIGHT", "OUTCOME_UNKNOWN", "APPLIED", "PARTIAL_APPLIED", "ROLLED_BACK", "ABANDONED"],
  OUTCOME_UNKNOWN: ["RECONCILED_APPLIED", "RECONCILED_NOT_APPLIED", "PARTIAL_APPLIED", "ROLLED_BACK", "ABANDONED"],
  APPLIED: [],
  NOT_APPLIED: [],
  PARTIAL_APPLIED: [],
  RECONCILED_APPLIED: [],
  RECONCILED_NOT_APPLIED: [],
  ROLLED_BACK: [],
  ABANDONED: [],
  LEGACY_IMPORTED: [],
});

export const STEP_STATES = [
  "PENDING",
  "IN_FLIGHT",
  "APPLIED",
  "NOT_APPLIED",
  "OUTCOME_UNKNOWN",
  "RECONCILED_APPLIED",
  "RECONCILED_NOT_APPLIED",
] as const;

export const TERMINAL_STEP_STATES = [
  "APPLIED",
  "NOT_APPLIED",
  "RECONCILED_APPLIED",
  "RECONCILED_NOT_APPLIED",
] as const;

export type StepState = (typeof STEP_STATES)[number];
export type TerminalStepState = (typeof TERMINAL_STEP_STATES)[number];

export const TERMINAL_STEP_STATE_SET: ReadonlySet<string> = new Set(TERMINAL_STEP_STATES);

export function isTerminalStepState(state: string): state is TerminalStepState {
  return TERMINAL_STEP_STATE_SET.has(state);
}

export type PersistenceErrorCode =
  | "INVALID_ALIAS"
  | "INVALID_STATE_TRANSITION"
  | "NOT_FOUND"
  | "DUPLICATE_OPERATION"
  | "FENCING_STALE"
  | "CAS_CONFLICT"
  | "TERMINAL_IMMUTABLE"
  | "STEP_ALREADY_ATTEMPTED"
  | "STEP_TERMINAL_IMMUTABLE"
  | "SQLITE_BUSY"
  | "INTEGRITY_FAILED"
  | "REDACTION_FAILED"
  | "BACKUP_FAILED"
  | "RESTORE_FAILED"
  | "MIGRATION_FAILED"
  | "DRIVER_CLOSED";

export class PersistenceError extends Error {
  readonly code: PersistenceErrorCode;
  readonly details?: Readonly<Record<string, unknown>>;

  constructor(code: PersistenceErrorCode, message: string, options?: { cause?: unknown; details?: Record<string, unknown> }) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "PersistenceError";
    this.code = code;
    if (options?.details) {
      this.details = Object.freeze({ ...options.details });
    }
  }
}

export interface FencingAllocation {
  readonly token: number;
  readonly updatedAt: string;
}

export interface PersistedErrorRecord {
  readonly message: string;
  readonly redacted: boolean;
  readonly failedClosed: boolean;
  readonly findingCount: number;
}

export interface OperationRecord {
  readonly opId: string;
  readonly account: string;
  readonly product: OperationProduct;
  readonly tool: string;
  readonly summary: string;
  readonly state: OperationState;
  readonly fencingToken: number;
  readonly version: number;
  readonly idempotencyKey: string | null;
  readonly providerRequestId: string | null;
  readonly requestPayload: unknown | null;
  readonly resultPayload: unknown | null;
  readonly error: PersistedErrorRecord | null;
  readonly redacted: boolean;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface OperationEventRecord {
  readonly eventId: number;
  readonly opId: string;
  readonly fencingToken: number;
  readonly fromState: OperationState | null;
  readonly toState: OperationState;
  readonly eventType: string;
  readonly detail: unknown | null;
  readonly createdAt: string;
}

export interface SnapshotRecord {
  readonly snapshotId: number;
  readonly opId: string;
  readonly entity: string;
  readonly resourceName: string;
  readonly values: Record<string, unknown>;
  readonly containsRedacted: boolean;
  readonly createdAt: string;
}

export interface SnapshotInput {
  readonly entity: string;
  readonly resourceName: string;
  readonly values: Record<string, unknown>;
}

export interface OperationStepInput {
  readonly stepIndex: number;
  readonly stepName: string;
}

export interface OperationStepRecord {
  readonly opId: string;
  readonly stepIndex: number;
  readonly stepName: string;
  readonly stepState: StepState;
  readonly attemptCount: 0 | 1;
  readonly fencingToken: number;
  readonly version: number;
  readonly providerRequestId: string | null;
  readonly artifact: unknown | null;
  readonly error: PersistedErrorRecord | null;
  readonly redacted: boolean;
  readonly claimedAt: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface BeginOperationIntentInput {
  readonly opId?: string;
  readonly product: OperationProduct;
  readonly tool: string;
  readonly summary: string;
  readonly idempotencyKey?: string;
  readonly requestPayload?: unknown;
  readonly snapshots?: readonly SnapshotInput[];
  readonly steps?: readonly OperationStepInput[];
}

export interface BeginOperationIntentResult {
  readonly operation: OperationRecord;
  readonly fencing: FencingAllocation;
  readonly snapshots: readonly SnapshotRecord[];
  readonly steps: readonly OperationStepRecord[];
}

export interface ClaimStepAttemptInput {
  readonly opId: string;
  readonly stepIndex: number;
  readonly fencingToken: number;
  readonly expectedOperationVersion: number;
}

export interface ClaimStepAttemptResult {
  readonly operation: OperationRecord;
  readonly step: OperationStepRecord;
}

export interface CompleteStepAttemptInput {
  readonly opId: string;
  readonly stepIndex: number;
  readonly fencingToken: number;
  readonly expectedOperationVersion: number;
  readonly expectedStepVersion: number;
  readonly stepOutcome: "APPLIED" | "NOT_APPLIED" | "OUTCOME_UNKNOWN";
  readonly providerRequestId?: string;
  readonly artifact?: unknown;
  readonly resultPayload?: unknown;
  readonly error?: unknown;
  readonly isFinalStep: boolean;
}

export interface CompleteStepAttemptResult {
  readonly operation: OperationRecord;
  readonly step: OperationStepRecord;
  readonly steps: readonly OperationStepRecord[];
}

export interface MarkCrashedInFlightInput {
  readonly opId: string;
  readonly fencingToken: number;
  readonly expectedOperationVersion: number;
  readonly reason: string;
}

export interface MarkCrashedInFlightResult {
  readonly operation: OperationRecord;
  readonly steps: readonly OperationStepRecord[];
}

export interface TransitionOperationInput {
  readonly opId: string;
  readonly fencingToken: number;
  readonly expectedVersion: number;
  readonly toState: OperationState;
  readonly eventType?: string;
  readonly resultPayload?: unknown;
  readonly error?: unknown;
  readonly detail?: unknown;
}

export interface RecordSnapshotInput {
  readonly opId: string;
  readonly fencingToken: number;
  readonly expectedVersion: number;
  readonly entity: string;
  readonly resourceName: string;
  readonly values: Record<string, unknown>;
}

export interface ListOperationsOptions {
  readonly limit?: number;
  readonly states?: readonly OperationState[];
}

export interface LegacyImportSummary {
  readonly sourcePath: string;
  readonly sourceSha256: string;
  readonly totalLines: number;
  readonly importedCount: number;
  readonly alreadyImportedCount: number;
  readonly skippedMalformedLines: number;
  readonly malformedLineNumbers: readonly number[];
  readonly redactedCount: number;
}

export interface BackupResult {
  readonly destinationPath: string;
  readonly sizeBytes: number;
  readonly integrityOk: boolean;
  readonly createdAt: string;
}

export interface RestoreResult {
  readonly sourceBackupPath: string;
  readonly targetPath: string;
  readonly preRestoreBackupPath: string | null;
  readonly integrityOk: boolean;
  readonly schemaVersion: number;
  readonly restoredAt: string;
}

export interface RecoveryInspection {
  readonly dbPath: string;
  readonly integrityOk: boolean;
  readonly quickCheck: string;
  readonly schemaVersion: number;
  readonly currentFencingToken: number;
  readonly inFlightOperations: readonly OperationRecord[];
  readonly stepsByOpId: Readonly<Record<string, readonly OperationStepRecord[]>>;
}

export interface CheckpointResult {
  readonly busy: number;
  readonly log: number;
  readonly checkpointed: number;
}

export interface SqliteDriverOptions {
  readonly filepath: string;
  readonly busyTimeoutMs?: number;
  readonly readonly?: boolean;
  readonly fileMustExist?: boolean;
}

export interface SqliteStoreOptions {
  readonly alias: string;
  readonly dbPath?: string;
  readonly busyTimeoutMs?: number;
  readonly driverFactory?: (options: SqliteDriverOptions) => SqliteDriver;
}

export interface SqliteRunResult {
  readonly changes: number;
  readonly lastInsertRowid: number | bigint;
}

export interface SqlitePreparedStatement<TRow = Record<string, unknown>, TParams extends unknown[] = unknown[]> {
  run(...params: TParams): SqliteRunResult;
  get(...params: TParams): TRow | undefined;
  all(...params: TParams): TRow[];
}

export interface SqliteDriver {
  readonly filepath: string;
  readonly open: boolean;
  readonly inTransaction: boolean;
  prepare<TRow = Record<string, unknown>, TParams extends unknown[] = unknown[]>(
    sql: string,
  ): SqlitePreparedStatement<TRow, TParams>;
  exec(sql: string): void;
  pragma<T = unknown>(source: string, options?: { simple?: boolean }): T;
  transactionImmediate<T>(fn: () => T): T;
  backup(destinationPath: string): Promise<void>;
  checkpoint(mode?: "PASSIVE" | "FULL" | "RESTART" | "TRUNCATE"): CheckpointResult;
  enforceFilePermissions(): void;
  close(options?: { checkpointOnClose?: boolean }): void;
}
