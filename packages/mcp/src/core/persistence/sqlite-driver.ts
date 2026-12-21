// Thin SQLite driver abstraction and better-sqlite3@12.9.0 adapter.
// Isolates native driver calls, WAL PRAGMAs, POSIX file permissions, and short BEGIN IMMEDIATE transactions.

import Database from "better-sqlite3";
import { chmodSync, existsSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import {
  PersistenceError,
  type CheckpointResult,
  type SqliteDriver,
  type SqliteDriverOptions,
  type SqlitePreparedStatement,
  type SqliteRunResult,
} from "./types.js";

export const DEFAULT_BUSY_TIMEOUT_MS = 5000;
const VALID_CHECKPOINT_MODES = new Set(["PASSIVE", "FULL", "RESTART", "TRUNCATE"]);

export function isSqliteBusyError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const code = (err as { code?: unknown }).code;
  return (
    code === "SQLITE_BUSY" ||
    code === "SQLITE_BUSY_SNAPSHOT" ||
    code === "SQLITE_BUSY_RECOVERY" ||
    code === "SQLITE_LOCKED"
  );
}

export function isSqliteConstraintOrAbortError(err: unknown, token: string): boolean {
  if (!err || typeof err !== "object") return false;
  const msg = (err as { message?: unknown }).message;
  return typeof msg === "string" && msg.includes(token);
}

function normalizeBusyTimeout(value: number | undefined): number {
  if (value === undefined) return DEFAULT_BUSY_TIMEOUT_MS;
  if (!Number.isFinite(value) || value < 0) {
    throw new PersistenceError("SQLITE_BUSY", `Invalid busyTimeoutMs: ${String(value)}`);
  }
  return Math.floor(value);
}

function applyPosixMode(path: string, mode: number): void {
  // POSIX permissions are enforced explicitly on Linux/macOS.
  // On Windows, chmod does not enforce NTFS ACLs; per-user NTFS directory ACLs are relied upon instead.
  if (process.platform === "win32") return;
  if (existsSync(path)) {
    chmodSync(path, mode);
  }
}

function ensurePrivateDirectory(filepath: string): void {
  if (filepath === ":memory:") return;
  const dir = dirname(filepath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  applyPosixMode(dir, 0o700);
}

function wrapSqliteError(err: unknown, fallbackMessage: string): never {
  if (err instanceof PersistenceError) throw err;
  if (isSqliteBusyError(err)) {
    throw new PersistenceError("SQLITE_BUSY", `SQLite database is busy: ${(err as Error).message}`, { cause: err });
  }
  if (isSqliteConstraintOrAbortError(err, "TERMINAL_STATE_IMMUTABLE")) {
    throw new PersistenceError("TERMINAL_IMMUTABLE", "Cannot modify a terminal operation record", { cause: err });
  }
  throw err instanceof Error ? err : new Error(fallbackMessage);
}

export class BetterSqlite3Driver implements SqliteDriver {
  readonly filepath: string;
  private readonly db: Database.Database;
  private readonly isReadonly: boolean;

  constructor(options: SqliteDriverOptions) {
    this.filepath = options.filepath;
    this.isReadonly = options.readonly === true;
    const busyTimeoutMs = normalizeBusyTimeout(options.busyTimeoutMs);

    if (!this.isReadonly) {
      ensurePrivateDirectory(this.filepath);
    }

    try {
      this.db = new Database(this.filepath, {
        readonly: this.isReadonly,
        fileMustExist: options.fileMustExist ?? this.isReadonly,
        timeout: busyTimeoutMs,
      });
    } catch (err) {
      wrapSqliteError(err, `Failed to open SQLite database at ${this.filepath}`);
    }

    try {
      this.db.pragma(`busy_timeout = ${busyTimeoutMs}`);

      if (!this.isReadonly) {
        const journalMode = String(this.db.pragma("journal_mode = WAL", { simple: true })).toLowerCase();
        if (this.filepath !== ":memory:" && journalMode !== "wal") {
          throw new PersistenceError(
            "INTEGRITY_FAILED",
            `Expected SQLite journal_mode=wal for ${this.filepath}, got "${journalMode}"`,
          );
        }
        this.db.pragma("synchronous = FULL");
        this.db.pragma("foreign_keys = ON");
        this.db.pragma("temp_store = MEMORY");
        if (process.platform === "darwin") {
          this.db.pragma("fullfsync = ON");
        }
        this.enforceFilePermissions();
      }

      const quickRows = this.db.pragma("quick_check") as Array<{ quick_check?: string }>;
      const quickOk =
        Array.isArray(quickRows) &&
        quickRows.length === 1 &&
        quickRows[0]?.quick_check === "ok";
      if (!quickOk) {
        const summary = Array.isArray(quickRows)
          ? quickRows.map((r) => String(r?.quick_check ?? "unknown")).join("; ")
          : String(quickRows);
        throw new PersistenceError(
          "INTEGRITY_FAILED",
          `SQLite quick_check failed for ${this.filepath}: ${summary}`,
        );
      }
    } catch (err) {
      try {
        this.db.close();
      } catch {
        // Ignore close errors while unwinding a failed open.
      }
      wrapSqliteError(err, `Failed to initialize SQLite database at ${this.filepath}`);
    }
  }

  get open(): boolean {
    return this.db.open;
  }

  get inTransaction(): boolean {
    return this.db.inTransaction;
  }

  private assertOpen(): void {
    if (!this.db.open) {
      throw new PersistenceError("DRIVER_CLOSED", `SQLite database is already closed: ${this.filepath}`);
    }
  }

  prepare<TRow = Record<string, unknown>, TParams extends unknown[] = unknown[]>(
    sql: string,
  ): SqlitePreparedStatement<TRow, TParams> {
    this.assertOpen();
    const stmt = this.db.prepare(sql);
    return {
      run: (...params: TParams): SqliteRunResult => {
        try {
          const info = stmt.run(...params);
          return { changes: info.changes, lastInsertRowid: info.lastInsertRowid };
        } catch (err) {
          wrapSqliteError(err, "SQLite statement run failed");
        }
      },
      get: (...params: TParams): TRow | undefined => {
        try {
          return stmt.get(...params) as TRow | undefined;
        } catch (err) {
          wrapSqliteError(err, "SQLite statement get failed");
        }
      },
      all: (...params: TParams): TRow[] => {
        try {
          return stmt.all(...params) as TRow[];
        } catch (err) {
          wrapSqliteError(err, "SQLite statement all failed");
        }
      },
    };
  }

  exec(sql: string): void {
    this.assertOpen();
    try {
      this.db.exec(sql);
    } catch (err) {
      wrapSqliteError(err, "SQLite exec failed");
    }
  }

  pragma<T = unknown>(source: string, options?: { simple?: boolean }): T {
    this.assertOpen();
    try {
      return this.db.pragma(source, options) as T;
    } catch (err) {
      wrapSqliteError(err, `SQLite PRAGMA failed: ${source}`);
    }
  }

  transactionImmediate<T>(fn: () => T): T {
    this.assertOpen();
    if (this.db.inTransaction) {
      throw new PersistenceError(
        "INVALID_STATE_TRANSITION",
        "Nested transactionImmediate() is not permitted; keep SQLite transactions flat and short.",
      );
    }
    try {
      this.db.exec("BEGIN IMMEDIATE");
    } catch (err) {
      wrapSqliteError(err, "Failed to acquire BEGIN IMMEDIATE write transaction");
    }
    try {
      const result = fn();
      this.db.exec("COMMIT");
      if (!this.isReadonly) {
        this.enforceFilePermissions();
      }
      return result;
    } catch (err) {
      if (this.db.inTransaction) {
        try {
          this.db.exec("ROLLBACK");
        } catch {
          // Preserve original error if rollback also fails after an auto-rollback.
        }
      }
      wrapSqliteError(err, "SQLite BEGIN IMMEDIATE transaction failed");
    }
  }

  async backup(destinationPath: string): Promise<void> {
    this.assertOpen();
    ensurePrivateDirectory(destinationPath);
    try {
      await this.db.backup(destinationPath);
      applyPosixMode(destinationPath, 0o600);
    } catch (err) {
      throw new PersistenceError(
        "BACKUP_FAILED",
        `SQLite online backup failed for ${destinationPath}: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    }
  }

  checkpoint(mode: "PASSIVE" | "FULL" | "RESTART" | "TRUNCATE" = "PASSIVE"): CheckpointResult {
    this.assertOpen();
    if (!VALID_CHECKPOINT_MODES.has(mode)) {
      throw new PersistenceError(
        "INVALID_STATE_TRANSITION",
        `Invalid SQLite checkpoint mode: expected PASSIVE, FULL, RESTART, or TRUNCATE`,
      );
    }
    const rows = this.pragma<Array<{ busy: number; log: number; checkpointed: number }>>(
      `wal_checkpoint(${mode})`,
    );
    const first = Array.isArray(rows) && rows.length > 0 ? rows[0] : { busy: 0, log: 0, checkpointed: 0 };
    return {
      busy: Number(first.busy ?? 0),
      log: Number(first.log ?? 0),
      checkpointed: Number(first.checkpointed ?? 0),
    };
  }

  enforceFilePermissions(): void {
    if (this.filepath === ":memory:" || process.platform === "win32") return;
    applyPosixMode(this.filepath, 0o600);
    applyPosixMode(`${this.filepath}-wal`, 0o600);
    applyPosixMode(`${this.filepath}-shm`, 0o600);
  }

  close(options?: { checkpointOnClose?: boolean }): void {
    if (!this.db.open) return;
    const shouldCheckpoint = options?.checkpointOnClose !== false && !this.isReadonly && this.filepath !== ":memory:";
    if (shouldCheckpoint) {
      try {
        this.db.pragma("wal_checkpoint(TRUNCATE)");
      } catch {
        // Another active reader may hold a lock; closing remains safe in WAL mode.
      }
      this.enforceFilePermissions();
    }
    this.db.close();
  }
}

export function createBetterSqlite3Driver(options: SqliteDriverOptions): SqliteDriver {
  return new BetterSqlite3Driver(options);
}
