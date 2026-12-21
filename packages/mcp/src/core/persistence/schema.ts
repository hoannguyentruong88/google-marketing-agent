// Versioned transactional schema migrations and SQLite-enforced immutability triggers (P3.2.1 + P3.2.2.1).

import {
  PersistenceError,
  TERMINAL_OPERATION_STATES,
  TERMINAL_STEP_STATES,
  type SqliteDriver,
} from "./types.js";

export const CURRENT_SCHEMA_VERSION = 2;

export interface SchemaMigration {
  readonly version: number;
  readonly name: string;
  /**
   * SQLite requires PRAGMA foreign_keys = OFF to be executed OUTSIDE a transaction
   * before rebuilding a table referenced by foreign keys. The runner restores
   * PRAGMA foreign_keys = ON in a guaranteed finally block and runs PRAGMA foreign_key_check.
   */
  readonly requiresForeignKeysOff?: boolean;
  readonly up: (driver: SqliteDriver, nowIso: string) => void;
}

const V1_TERMINAL_SQL_LIST = [
  "APPLIED",
  "NOT_APPLIED",
  "RECONCILED_APPLIED",
  "RECONCILED_NOT_APPLIED",
  "ROLLED_BACK",
  "ABANDONED",
  "LEGACY_IMPORTED",
]
  .map((s) => `'${s}'`)
  .join(", ");

const V2_TERMINAL_SQL_LIST = TERMINAL_OPERATION_STATES.map((s) => `'${s}'`).join(", ");
const V2_STEP_TERMINAL_SQL_LIST = TERMINAL_STEP_STATES.map((s) => `'${s}'`).join(", ");

export const MIGRATIONS: readonly SchemaMigration[] = [
  {
    version: 1,
    name: "initial_p3_2_1_persistence_core",
    up: (driver: SqliteDriver, nowIso: string) => {
      driver.exec(`
        CREATE TABLE IF NOT EXISTS fencing_state (
          singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
          current_token INTEGER NOT NULL DEFAULT 0 CHECK (current_token >= 0),
          updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS operations (
          op_id TEXT PRIMARY KEY,
          account TEXT NOT NULL,
          product TEXT NOT NULL CHECK (product IN ('ads', 'gtm', 'ga4')),
          tool TEXT NOT NULL,
          summary TEXT NOT NULL,
          state TEXT NOT NULL CHECK (state IN (
            'INTENT_RECORDED',
            'IN_FLIGHT',
            'PARTIAL_STEP',
            'OUTCOME_UNKNOWN',
            'APPLIED',
            'NOT_APPLIED',
            'RECONCILED_APPLIED',
            'RECONCILED_NOT_APPLIED',
            'ROLLED_BACK',
            'ABANDONED',
            'LEGACY_IMPORTED'
          )),
          fencing_token INTEGER NOT NULL CHECK (fencing_token >= 0),
          version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
          idempotency_key TEXT UNIQUE,
          request_payload_json TEXT,
          result_payload_json TEXT,
          error_json TEXT,
          redacted INTEGER NOT NULL DEFAULT 0 CHECK (redacted IN (0, 1)),
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_operations_account_created
          ON operations(account, created_at DESC);

        CREATE INDEX IF NOT EXISTS idx_operations_state
          ON operations(state);

        CREATE TRIGGER IF NOT EXISTS trg_operations_terminal_immutable
        BEFORE UPDATE ON operations
        WHEN OLD.state IN (${V1_TERMINAL_SQL_LIST})
        BEGIN
          SELECT RAISE(ABORT, 'TERMINAL_STATE_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_operations_no_delete
        BEFORE DELETE ON operations
        BEGIN
          SELECT RAISE(ABORT, 'OPERATIONS_DELETE_FORBIDDEN');
        END;

        CREATE TABLE IF NOT EXISTS operation_events (
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          op_id TEXT NOT NULL REFERENCES operations(op_id) ON DELETE RESTRICT,
          fencing_token INTEGER NOT NULL CHECK (fencing_token >= 0),
          from_state TEXT,
          to_state TEXT NOT NULL,
          event_type TEXT NOT NULL,
          detail_json TEXT,
          created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_operation_events_op
          ON operation_events(op_id, event_id ASC);

        CREATE TRIGGER IF NOT EXISTS trg_operation_events_no_update
        BEFORE UPDATE ON operation_events
        BEGIN
          SELECT RAISE(ABORT, 'OPERATION_EVENTS_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_operation_events_no_delete
        BEFORE DELETE ON operation_events
        BEGIN
          SELECT RAISE(ABORT, 'OPERATION_EVENTS_IMMUTABLE');
        END;

        CREATE TABLE IF NOT EXISTS snapshots (
          snapshot_id INTEGER PRIMARY KEY AUTOINCREMENT,
          op_id TEXT NOT NULL REFERENCES operations(op_id) ON DELETE RESTRICT,
          entity TEXT NOT NULL,
          resource_name TEXT NOT NULL,
          values_json TEXT NOT NULL,
          contains_redacted INTEGER NOT NULL DEFAULT 0 CHECK (contains_redacted IN (0, 1)),
          created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_snapshots_op
          ON snapshots(op_id, snapshot_id ASC);

        CREATE TRIGGER IF NOT EXISTS trg_snapshots_no_update
        BEFORE UPDATE ON snapshots
        BEGIN
          SELECT RAISE(ABORT, 'SNAPSHOTS_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_snapshots_no_delete
        BEFORE DELETE ON snapshots
        BEGIN
          SELECT RAISE(ABORT, 'SNAPSHOTS_IMMUTABLE');
        END;
      `);

      driver
        .prepare(
          `INSERT OR IGNORE INTO fencing_state (singleton, current_token, updated_at) VALUES (1, 0, ?)`,
        )
        .run(nowIso);
    },
  },
  {
    version: 2,
    name: "p3_2_2_1_partial_applied_and_operation_steps",
    requiresForeignKeysOff: true,
    up: (driver: SqliteDriver) => {
      driver.exec(`
        CREATE TABLE operations_v2 (
          op_id TEXT PRIMARY KEY,
          account TEXT NOT NULL,
          product TEXT NOT NULL CHECK (product IN ('ads', 'gtm', 'ga4')),
          tool TEXT NOT NULL,
          summary TEXT NOT NULL,
          state TEXT NOT NULL CHECK (state IN (
            'INTENT_RECORDED',
            'IN_FLIGHT',
            'PARTIAL_STEP',
            'OUTCOME_UNKNOWN',
            'APPLIED',
            'NOT_APPLIED',
            'PARTIAL_APPLIED',
            'RECONCILED_APPLIED',
            'RECONCILED_NOT_APPLIED',
            'ROLLED_BACK',
            'ABANDONED',
            'LEGACY_IMPORTED'
          )),
          fencing_token INTEGER NOT NULL CHECK (fencing_token >= 0),
          version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
          idempotency_key TEXT,
          provider_request_id TEXT,
          request_payload_json TEXT,
          result_payload_json TEXT,
          error_json TEXT,
          redacted INTEGER NOT NULL DEFAULT 0 CHECK (redacted IN (0, 1)),
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          UNIQUE (account, idempotency_key)
        );

        INSERT INTO operations_v2 (
          op_id, account, product, tool, summary, state,
          fencing_token, version, idempotency_key, provider_request_id,
          request_payload_json, result_payload_json, error_json,
          redacted, created_at, updated_at
        )
        SELECT
          op_id, account, product, tool, summary, state,
          fencing_token, version, idempotency_key, NULL,
          request_payload_json, result_payload_json, error_json,
          redacted, created_at, updated_at
        FROM operations;

        DROP TRIGGER IF EXISTS trg_operations_terminal_immutable;
        DROP TRIGGER IF EXISTS trg_operations_no_delete;
        DROP TABLE operations;
        ALTER TABLE operations_v2 RENAME TO operations;

        CREATE INDEX idx_operations_account_created
          ON operations(account, created_at DESC);

        CREATE INDEX idx_operations_state
          ON operations(state);

        CREATE TRIGGER trg_operations_terminal_immutable
        BEFORE UPDATE ON operations
        WHEN OLD.state IN (${V2_TERMINAL_SQL_LIST})
        BEGIN
          SELECT RAISE(ABORT, 'TERMINAL_STATE_IMMUTABLE');
        END;

        CREATE TRIGGER trg_operations_no_delete
        BEFORE DELETE ON operations
        BEGIN
          SELECT RAISE(ABORT, 'OPERATIONS_DELETE_FORBIDDEN');
        END;

        CREATE TABLE operation_steps (
          op_id TEXT NOT NULL REFERENCES operations(op_id) ON DELETE RESTRICT,
          step_index INTEGER NOT NULL CHECK (step_index >= 1),
          step_name TEXT NOT NULL,
          step_state TEXT NOT NULL CHECK (step_state IN (
            'PENDING',
            'IN_FLIGHT',
            'APPLIED',
            'NOT_APPLIED',
            'OUTCOME_UNKNOWN',
            'RECONCILED_APPLIED',
            'RECONCILED_NOT_APPLIED'
          )),
          attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count IN (0, 1)),
          fencing_token INTEGER NOT NULL CHECK (fencing_token >= 0),
          version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
          provider_request_id TEXT,
          artifact_json TEXT,
          error_json TEXT,
          redacted INTEGER NOT NULL DEFAULT 0 CHECK (redacted IN (0, 1)),
          claimed_at TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          PRIMARY KEY (op_id, step_index)
        );

        CREATE INDEX idx_operation_steps_state
          ON operation_steps(step_state);

        CREATE TRIGGER trg_operation_steps_attempt_monotonic
        BEFORE UPDATE ON operation_steps
        WHEN NEW.attempt_count < OLD.attempt_count
          OR (OLD.attempt_count = 1 AND NEW.step_state = 'PENDING')
        BEGIN
          SELECT RAISE(ABORT, 'STEP_ALREADY_ATTEMPTED');
        END;

        CREATE TRIGGER trg_operation_steps_terminal_immutable
        BEFORE UPDATE ON operation_steps
        WHEN OLD.step_state IN (${V2_STEP_TERMINAL_SQL_LIST})
        BEGIN
          SELECT RAISE(ABORT, 'STEP_TERMINAL_IMMUTABLE');
        END;

        CREATE TRIGGER trg_operation_steps_no_delete
        BEFORE DELETE ON operation_steps
        BEGIN
          SELECT RAISE(ABORT, 'OPERATION_STEPS_DELETE_FORBIDDEN');
        END;
      `);
    },
  },
];

export function getSchemaVersion(driver: SqliteDriver): number {
  const tableRow = driver
    .prepare<{ name: string }>(
      `SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'`,
    )
    .get();
  if (!tableRow) return 0;
  const row = driver
    .prepare<{ version: number | null }>(`SELECT MAX(version) AS version FROM schema_migrations`)
    .get();
  return row?.version ?? 0;
}

export function applySchemaMigrations(
  driver: SqliteDriver,
  options?: { targetVersion?: number; migrations?: readonly SchemaMigration[] },
): number {
  const migrationList = options?.migrations ?? MIGRATIONS;
  const maxSupportedVersion = options?.targetVersion ?? CURRENT_SCHEMA_VERSION;

  // Ensure schema_migrations table exists before inspecting pending migrations.
  const initialVersion = driver.transactionImmediate(() => {
    driver.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );
    `);
    const v = getSchemaVersion(driver);
    if (v > CURRENT_SCHEMA_VERSION) {
      throw new PersistenceError(
        "MIGRATION_FAILED",
        `Database schema version ${v} is newer than supported version ${CURRENT_SCHEMA_VERSION}`,
      );
    }
    return v;
  });

  let appliedVersion = initialVersion;
  const pending = migrationList.filter(
    (m) => m.version > initialVersion && m.version <= maxSupportedVersion,
  );

  for (const migration of pending) {
    const needsFkOff = migration.requiresForeignKeysOff === true;
    if (needsFkOff) {
      // Must be executed outside any transaction per SQLite semantics.
      driver.pragma("foreign_keys = OFF");
    }

    try {
      appliedVersion = driver.transactionImmediate(() => {
        const currentInsideTx = getSchemaVersion(driver);
        if (migration.version <= currentInsideTx) {
          return currentInsideTx;
        }
        const nowIso = new Date().toISOString();
        migration.up(driver, nowIso);
        if (needsFkOff) {
          // Validate foreign keys INSIDE the transaction before recording schema_migrations / COMMIT
          // so any dangling reference rolls back atomically to the prior schema version.
          const fkViolations = driver.pragma<unknown[]>("foreign_key_check");
          if (Array.isArray(fkViolations) && fkViolations.length > 0) {
            throw new PersistenceError(
              "INTEGRITY_FAILED",
              `Foreign key violations detected during schema migration v${migration.version}: ${fkViolations.length} row(s)`,
            );
          }
        }
        driver
          .prepare(`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`)
          .run(migration.version, migration.name, nowIso);
        return migration.version;
      });
    } finally {
      if (needsFkOff) {
        driver.pragma("foreign_keys = ON");
      }
    }

    // Fail-closed post-migration validation: full database integrity must be clean.
    if (needsFkOff) {
      const integrityRows = driver.pragma<Array<{ integrity_check?: string }>>("integrity_check");
      const integrityOk =
        Array.isArray(integrityRows) &&
        integrityRows.length === 1 &&
        integrityRows[0]?.integrity_check === "ok";
      if (!integrityOk) {
        throw new PersistenceError(
          "INTEGRITY_FAILED",
          `SQLite integrity_check failed after schema migration v${migration.version}`,
        );
      }
    }
  }

  return appliedVersion;
}
