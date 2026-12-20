// Public exports for P3.2.1 SQLite WAL persistence core.

export {
  ALLOWED_STATE_TRANSITIONS,
  NON_TERMINAL_OPERATION_STATES,
  PersistenceError,
  TERMINAL_OPERATION_STATES,
  TERMINAL_OPERATION_STATE_SET,
  isTerminalOperationState,
} from "./types.js";
export type {
  BackupResult,
  BeginOperationIntentInput,
  BeginOperationIntentResult,
  CheckpointResult,
  FencingAllocation,
  LegacyImportSummary,
  ListOperationsOptions,
  NonTerminalOperationState,
  OperationEventRecord,
  OperationProduct,
  OperationRecord,
  OperationState,
  PersistedErrorRecord,
  PersistenceErrorCode,
  RecordSnapshotInput,
  RecoveryInspection,
  RestoreResult,
  SnapshotInput,
  SnapshotRecord,
  SqliteDriver,
  SqliteDriverOptions,
  SqlitePreparedStatement,
  SqliteRunResult,
  SqliteStoreOptions,
  TerminalOperationState,
  TransitionOperationInput,
} from "./types.js";

export {
  BetterSqlite3Driver,
  DEFAULT_BUSY_TIMEOUT_MS,
  createBetterSqlite3Driver,
  isSqliteBusyError,
  isSqliteConstraintOrAbortError,
} from "./sqlite-driver.js";

export {
  CURRENT_SCHEMA_VERSION,
  applySchemaMigrations,
  getSchemaVersion,
} from "./schema.js";

export {
  SqlitePersistenceStore,
  resolveAccountDbPath,
} from "./sqlite-store.js";
