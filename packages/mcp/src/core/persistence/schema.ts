// Versioned transactional schema migrations and SQLite-enforced immutability triggers (P3.2.1).

import {
  PersistenceError,
  TERMINAL_OPERATION_STATES,
  type SqliteDriver,
} from "./types.js";

export const CURRENT_SCHEMA_VERSION = 2;

interface SchemaMigration {
  readonly version: number;
  readonly name: string;
  readonly requiresForeignKeysOff?: boolean;
  readonly up: (driver: SqliteDriver, nowIso: string) => void;
}

const TERMINAL_SQL_LIST = TERMINAL_OPERATION_STATES.map((s) => `'${s}'`).join(", ");

const MIGRATIONS: readonly SchemaMigration[] = [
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
        WHEN OLD.state IN (${TERMINAL_SQL_LIST})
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
    name: "account_scoped_idempotency_key_and_account_immutability",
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
            'RECONCILED_APPLIED',
            'RECONCILED_NOT_APPLIED',
            'ROLLED_BACK',
            'ABANDONED',
            'LEGACY_IMPORTED'
          )),
          fencing_token INTEGER NOT NULL CHECK (fencing_token >= 0),
          version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
          idempotency_key TEXT,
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
          fencing_token, version, idempotency_key,
          request_payload_json, result_payload_json, error_json,
          redacted, created_at, updated_at
        )
        SELECT
          op_id, account, product, tool, summary, state,
          fencing_token, version, idempotency_key,
          request_payload_json, result_payload_json, error_json,
          redacted, created_at, updated_at
        FROM operations;

        DROP TABLE operations;

        ALTER TABLE operations_v2 RENAME TO operations;

        CREATE INDEX IF NOT EXISTS idx_operations_account_created
          ON operations(account, created_at DESC);

        CREATE INDEX IF NOT EXISTS idx_operations_state
          ON operations(state);

        CREATE INDEX IF NOT EXISTS idx_operations_account_state
          ON operations(account, state);

        CREATE TRIGGER IF NOT EXISTS trg_operations_terminal_immutable
        BEFORE UPDATE ON operations
        WHEN OLD.state IN (${TERMINAL_SQL_LIST})
        BEGIN
          SELECT RAISE(ABORT, 'TERMINAL_STATE_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_operations_no_delete
        BEFORE DELETE ON operations
        BEGIN
          SELECT RAISE(ABORT, 'OPERATIONS_DELETE_FORBIDDEN');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_operations_account_immutable
        BEFORE UPDATE OF account ON operations
        WHEN NEW.account != OLD.account
        BEGIN
          SELECT RAISE(ABORT, 'OPERATIONS_ACCOUNT_IMMUTABLE');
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

export function applySchemaMigrations(driver: SqliteDriver): number {
  const preVersion = getSchemaVersion(driver);
  if (preVersion > CURRENT_SCHEMA_VERSION) {
    throw new PersistenceError(
      "MIGRATION_FAILED",
      `Database schema version ${preVersion} is newer than supported version ${CURRENT_SCHEMA_VERSION}`,
    );
  }
  if (preVersion === CURRENT_SCHEMA_VERSION) {
    return preVersion;
  }

  const needsForeignKeysOff = MIGRATIONS.some(
    (m) => m.version > preVersion && m.requiresForeignKeysOff === true,
  );
  const prevForeignKeys = needsForeignKeysOff
    ? Number(driver.pragma("foreign_keys", { simple: true }))
    : 0;

  if (needsForeignKeysOff) {
    driver.pragma("foreign_keys = OFF");
  }

  try {
    return driver.transactionImmediate(() => {
      driver.exec(`
        CREATE TABLE IF NOT EXISTS schema_migrations (
          version INTEGER PRIMARY KEY,
          name TEXT NOT NULL,
          applied_at TEXT NOT NULL
        );
      `);

      const currentVersion = getSchemaVersion(driver);
      if (currentVersion > CURRENT_SCHEMA_VERSION) {
        throw new PersistenceError(
          "MIGRATION_FAILED",
          `Database schema version ${currentVersion} is newer than supported version ${CURRENT_SCHEMA_VERSION}`,
        );
      }

      const insertMigration = driver.prepare(
        `INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
      );

      let appliedVersion = currentVersion;
      for (const migration of MIGRATIONS) {
        if (migration.version <= currentVersion) continue;
        const nowIso = new Date().toISOString();
        migration.up(driver, nowIso);
        if (migration.requiresForeignKeysOff) {
          const fkViolations = driver.pragma<unknown[]>("foreign_key_check");
          if (Array.isArray(fkViolations) && fkViolations.length > 0) {
            throw new PersistenceError(
              "MIGRATION_FAILED",
              `Foreign key integrity check failed during migration v${migration.version} (${fkViolations.length} violation(s))`,
            );
          }
        }
        insertMigration.run(migration.version, migration.name, nowIso);
        appliedVersion = migration.version;
      }

      return appliedVersion;
    });
  } finally {
    if (needsForeignKeysOff && prevForeignKeys === 1) {
      driver.pragma("foreign_keys = ON");
    }
  }
}
