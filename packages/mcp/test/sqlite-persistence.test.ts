import { afterEach, describe, expect, it } from "vitest";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  BetterSqlite3Driver,
  CURRENT_SCHEMA_VERSION,
  PersistenceError,
  SqlitePersistenceStore,
  applySchemaMigrations,
  getSchemaVersion,
  type OperationRecord,
  type SqliteDriver,
} from "../src/core/persistence/index.js";

const execFileAsync = promisify(execFile);
const __dirname = fileURLToPath(new URL(".", import.meta.url));
const WORKER_SCRIPT = resolve(__dirname, "fixtures/sqlite-fencing-worker.mjs");

const tempDirs: string[] = [];

function makeTempDir(prefix = "gma-p321-"): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup on Windows if handles are still releasing.
    }
  }
});

describe("P3.2.1 SQLite WAL persistence core", () => {
  describe("WAL configuration, PRAGMAs, permissions, and schema migrations", () => {
    it("configures WAL, synchronous FULL, foreign_keys ON, busy_timeout, and passes integrity checks", () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "state", "acme.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath, busyTimeoutMs: 4200 });

      try {
        expect(store.open).toBe(true);
        expect(store.schemaVersion).toBe(CURRENT_SCHEMA_VERSION);
        expect(String(store.driver.pragma("journal_mode", { simple: true })).toLowerCase()).toBe("wal");
        expect(Number(store.driver.pragma("synchronous", { simple: true }))).toBe(2); // FULL
        expect(Number(store.driver.pragma("foreign_keys", { simple: true }))).toBe(1); // ON
        expect(Number(store.driver.pragma("busy_timeout", { simple: true }))).toBe(4200);
        expect(String(store.driver.pragma("quick_check", { simple: true }))).toBe("ok");
        expect(String(store.driver.pragma("integrity_check", { simple: true }))).toBe("ok");

        // Trigger a write so WAL and SHM files exist while open.
        const intent = store.beginOperationIntent({
          product: "ads",
          tool: "ads_mutate",
          summary: "Update campaign budget",
        });
        expect(intent.fencing.token).toBe(1);
        expect(existsSync(`${dbPath}-wal`)).toBe(true);
        expect(existsSync(`${dbPath}-shm`)).toBe(true);

        if (process.platform !== "win32") {
          expect(statSync(join(dir, "state")).mode & 0o777).toBe(0o700);
          expect(statSync(dbPath).mode & 0o777).toBe(0o600);
          expect(statSync(`${dbPath}-wal`).mode & 0o777).toBe(0o600);
          expect(statSync(`${dbPath}-shm`).mode & 0o777).toBe(0o600);
        }
      } finally {
        store.close();
      }

      // Reopen is idempotent on migrations and preserves state.
      const reopened = new SqlitePersistenceStore({ alias: "acme", dbPath });
      try {
        expect(reopened.schemaVersion).toBe(CURRENT_SCHEMA_VERSION);
        expect(reopened.getCurrentFencingToken()).toBe(1);
        const migrations = reopened.driver
          .prepare<{ version: number; name: string }>(`SELECT version, name FROM schema_migrations ORDER BY version ASC`)
          .all();
        expect(migrations).toHaveLength(CURRENT_SCHEMA_VERSION);
        expect(migrations.map((m) => m.version)).toEqual([1, 2]);
      } finally {
        reopened.close();
      }
    });

    it("rejects unsafe or path-traversal account aliases", () => {
      const dir = makeTempDir();
      for (const badAlias of ["../escape", "Acme", "a/b", "a\\b", "", "-leading-dash"]) {
        expect(
          () => new SqlitePersistenceStore({ alias: badAlias, dbPath: join(dir, "test.sqlite") }),
        ).toThrowError(PersistenceError);
      }
    });

    it("fails closed when opening a corrupted database file", () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "corrupt.sqlite");
      writeFileSync(dbPath, Buffer.from("not-a-valid-sqlite-database-header-0000000000"));

      expect(() => new SqlitePersistenceStore({ alias: "acme", dbPath })).toThrow();
    });
  });

  describe("BEGIN IMMEDIATE atomic rollback and fault injection", () => {
    it("atomically rolls back fencing_state and operations when a fault occurs mid-transaction", () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "rollback.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });

      try {
        expect(store.getCurrentFencingToken()).toBe(0);

        expect(() =>
          store.driver.transactionImmediate(() => {
            const now = new Date().toISOString();
            const row = store.driver
              .prepare<{ current_token: number }>(
                `UPDATE fencing_state SET current_token = current_token + 1, updated_at = ? WHERE singleton = 1 RETURNING current_token`,
              )
              .get(now);
            expect(row?.current_token).toBe(1);

            store.driver
              .prepare(
                `INSERT INTO operations (
                   op_id, account, product, tool, summary, state,
                   fencing_token, version, created_at, updated_at
                 ) VALUES ('op-rolled-back', 'acme', 'ads', 'ads_mutate', 'fault test', 'INTENT_RECORDED', 1, 1, ?, ?)`,
              )
              .run(now, now);

            throw new Error("SIMULATED_CRASH_MID_TX");
          }),
        ).toThrow("SIMULATED_CRASH_MID_TX");

        expect(store.driver.inTransaction).toBe(false);
        expect(store.getCurrentFencingToken()).toBe(0);
        expect(store.getOperation("op-rolled-back")).toBeUndefined();
      } finally {
        store.close();
      }
    });

    it("rejects nested transactionImmediate calls and rolls back duplicate idempotencyKey cleanly", () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "dup.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });

      try {
        expect(() =>
          store.driver.transactionImmediate(() => {
            store.driver.transactionImmediate(() => "nested");
          }),
        ).toThrowError(PersistenceError);

        const first = store.beginOperationIntent({
          product: "ads",
          tool: "ads_mutate",
          summary: "Create campaign",
          idempotencyKey: "req-idem-001",
        });
        expect(first.fencing.token).toBe(1);

        let dupErr: unknown;
        try {
          store.beginOperationIntent({
            product: "ads",
            tool: "ads_mutate",
            summary: "Duplicate campaign",
            idempotencyKey: "req-idem-001",
          });
        } catch (err) {
          dupErr = err;
        }
        expect(dupErr).toBeInstanceOf(PersistenceError);
        expect((dupErr as PersistenceError).code).toBe("DUPLICATE_OPERATION");
        // Fencing token must NOT advance on rejected duplicate intent.
        expect(store.getCurrentFencingToken()).toBe(1);
      } finally {
        store.close();
      }
    });
  });

  describe("CAS, fencing-token enforcement, state machine, and terminal-state immutability", () => {
    it("enforces legal transitions, CAS version checks, stale fencing rejection, and snapshot attachment", () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "cas.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });

      try {
        const { operation, fencing } = store.beginOperationIntent({
          product: "ads",
          tool: "ads_mutate",
          summary: "Update campaign status",
          requestPayload: { campaignId: "123", status: "PAUSED" },
        });
        expect(operation.state).toBe("INTENT_RECORDED");
        expect(operation.version).toBe(1);
        expect(fencing.token).toBe(1);

        // Illegal skip directly from INTENT_RECORDED -> APPLIED must fail.
        expect(() =>
          store.transitionOperation({
            opId: operation.opId,
            fencingToken: fencing.token,
            expectedVersion: 1,
            toState: "APPLIED",
          }),
        ).toThrowError(expect.objectContaining({ code: "INVALID_STATE_TRANSITION" }));

        // Attach pre-mutation snapshot via CAS.
        const snapRes = store.recordSnapshot({
          opId: operation.opId,
          fencingToken: fencing.token,
          expectedVersion: 1,
          entity: "campaign",
          resourceName: "customers/123/campaigns/456",
          values: { status: "ENABLED" },
        });
        expect(snapRes.operation.version).toBe(2);
        expect(snapRes.snapshot.containsRedacted).toBe(false);

        // Stale expectedVersion=1 must fail with CAS_CONFLICT.
        expect(() =>
          store.transitionOperation({
            opId: operation.opId,
            fencingToken: fencing.token,
            expectedVersion: 1,
            toState: "IN_FLIGHT",
          }),
        ).toThrowError(expect.objectContaining({ code: "CAS_CONFLICT" }));

        // Stale fencing token must fail with FENCING_STALE.
        expect(() =>
          store.transitionOperation({
            opId: operation.opId,
            fencingToken: fencing.token + 99,
            expectedVersion: 2,
            toState: "IN_FLIGHT",
          }),
        ).toThrowError(expect.objectContaining({ code: "FENCING_STALE" }));

        // Valid INTENT_RECORDED -> IN_FLIGHT -> APPLIED lifecycle.
        const inFlight = store.transitionOperation({
          opId: operation.opId,
          fencingToken: fencing.token,
          expectedVersion: 2,
          toState: "IN_FLIGHT",
        });
        expect(inFlight.state).toBe("IN_FLIGHT");
        expect(inFlight.version).toBe(3);

        const applied = store.transitionOperation({
          opId: operation.opId,
          fencingToken: fencing.token,
          expectedVersion: 3,
          toState: "APPLIED",
          resultPayload: { resourceName: "customers/123/campaigns/456" },
        });
        expect(applied.state).toBe("APPLIED");
        expect(applied.version).toBe(4);

        const events = store.listOperationEvents(operation.opId);
        expect(events.map((e) => e.toState)).toEqual([
          "INTENT_RECORDED",
          "INTENT_RECORDED",
          "IN_FLIGHT",
          "APPLIED",
        ]);
      } finally {
        store.close();
      }
    });

    it("enforces terminal-state and event-log immutability at both store and raw SQLite trigger levels", () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "immutable.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });

      try {
        const { operation, fencing } = store.beginOperationIntent({
          product: "gtm",
          tool: "gtm_publish",
          summary: "Publish container v4",
        });
        const inFlight = store.transitionOperation({
          opId: operation.opId,
          fencingToken: fencing.token,
          expectedVersion: 1,
          toState: "IN_FLIGHT",
        });
        store.transitionOperation({
          opId: operation.opId,
          fencingToken: fencing.token,
          expectedVersion: inFlight.version,
          toState: "APPLIED",
        });

        // Store-level rejection on terminal state.
        expect(() =>
          store.transitionOperation({
            opId: operation.opId,
            fencingToken: fencing.token,
            expectedVersion: 3,
            toState: "ROLLED_BACK",
          }),
        ).toThrowError(expect.objectContaining({ code: "TERMINAL_IMMUTABLE" }));

        // Raw SQLite trigger rejects direct UPDATE on terminal row.
        expect(() =>
          store.driver
            .prepare(`UPDATE operations SET state = 'IN_FLIGHT' WHERE op_id = ?`)
            .run(operation.opId),
        ).toThrowError(expect.objectContaining({ code: "TERMINAL_IMMUTABLE" }));

        // Raw SQLite trigger forbids DELETE on operations.
        expect(() =>
          store.driver.prepare(`DELETE FROM operations WHERE op_id = ?`).run(operation.opId),
        ).toThrow(/OPERATIONS_DELETE_FORBIDDEN/);

        // Raw SQLite triggers forbid UPDATE and DELETE on operation_events.
        expect(() =>
          store.driver.prepare(`UPDATE operation_events SET event_type = 'TAMPERED'`).run(),
        ).toThrow(/OPERATION_EVENTS_IMMUTABLE/);
        expect(() =>
          store.driver.prepare(`DELETE FROM operation_events`).run(),
        ).toThrow(/OPERATION_EVENTS_IMMUTABLE/);
      } finally {
        store.close();
      }
    });
  });

  describe("SQLITE_BUSY contention and multi-process concurrent fencing", () => {
    it("surfaces SQLITE_BUSY deterministically when another connection holds BEGIN IMMEDIATE", () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "busy.sqlite");
      const store1 = new SqlitePersistenceStore({ alias: "acme", dbPath, busyTimeoutMs: 5000 });
      const store2 = new SqlitePersistenceStore({ alias: "acme", dbPath, busyTimeoutMs: 0 });

      try {
        store1.driver.exec("BEGIN IMMEDIATE");
        try {
          expect(() => store2.allocateFencingToken()).toThrowError(
            expect.objectContaining({ code: "SQLITE_BUSY" }),
          );
        } finally {
          store1.driver.exec("ROLLBACK");
        }

        // Once lock is released, store2 succeeds cleanly.
        const alloc = store2.allocateFencingToken();
        expect(alloc.token).toBe(1);
      } finally {
        store2.close({ checkpointOnClose: false });
        store1.close();
      }
    });

    it("allocates strictly contiguous unique fencing tokens across 3 concurrent OS processes", async () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "multiprocess.sqlite");
      const initStore = new SqlitePersistenceStore({ alias: "acme", dbPath });
      initStore.close();

      const workerCount = 3;
      const iterationsPerWorker = 20;
      const expectedTotal = workerCount * iterationsPerWorker;

      const workerPromises = Array.from({ length: workerCount }, (_, idx) =>
        execFileAsync(process.execPath, [
          WORKER_SCRIPT,
          dbPath,
          "acme",
          `W${idx + 1}`,
          String(iterationsPerWorker),
          "5000",
        ]),
      );

      const results = await Promise.all(workerPromises);
      const parsed = results.map((r) => JSON.parse(r.stdout.trim()) as { workerId: string; tokens: number[] });
      const allTokens = parsed.flatMap((p) => p.tokens).sort((a, b) => a - b);

      expect(allTokens).toHaveLength(expectedTotal);
      expect(new Set(allTokens).size).toBe(expectedTotal);
      expect(allTokens[0]).toBe(1);
      expect(allTokens[allTokens.length - 1]).toBe(expectedTotal);

      const verifyStore = new SqlitePersistenceStore({ alias: "acme", dbPath });
      try {
        expect(verifyStore.getCurrentFencingToken()).toBe(expectedTotal);
        expect(String(verifyStore.driver.pragma("integrity_check", { simple: true }))).toBe("ok");
        const opCount = verifyStore.driver
          .prepare<{ cnt: number; distinct_tokens: number }>(
            `SELECT COUNT(*) AS cnt, COUNT(DISTINCT fencing_token) AS distinct_tokens FROM operations`,
          )
          .get();
        expect(opCount?.cnt).toBe(expectedTotal);
        expect(opCount?.distinct_tokens).toBe(expectedTotal);
      } finally {
        verifyStore.close();
      }
    }, 30_000);
  });

  describe("Crash recovery inspection", () => {
    it("identifies non-terminal operations cleanly across restart without auto-mutating them", () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "recovery.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });

      const opApplied = store.beginOperationIntent({
        product: "ads",
        tool: "ads_mutate",
        summary: "Applied op",
      });
      store.transitionOperation({
        opId: opApplied.operation.opId,
        fencingToken: opApplied.fencing.token,
        expectedVersion: 1,
        toState: "IN_FLIGHT",
      });
      store.transitionOperation({
        opId: opApplied.operation.opId,
        fencingToken: opApplied.fencing.token,
        expectedVersion: 2,
        toState: "APPLIED",
      });

      const opIntent = store.beginOperationIntent({
        product: "ads",
        tool: "ads_mutate",
        summary: "Crashed before send",
      });

      const opInFlight = store.beginOperationIntent({
        product: "gtm",
        tool: "gtm_publish",
        summary: "Crashed during publish",
      });
      store.transitionOperation({
        opId: opInFlight.operation.opId,
        fencingToken: opInFlight.fencing.token,
        expectedVersion: 1,
        toState: "IN_FLIGHT",
      });

      const opUnknown = store.beginOperationIntent({
        product: "ga4",
        tool: "ga4_set_key_event",
        summary: "Timeout ambiguous outcome",
      });
      store.transitionOperation({
        opId: opUnknown.operation.opId,
        fencingToken: opUnknown.fencing.token,
        expectedVersion: 1,
        toState: "IN_FLIGHT",
      });
      store.transitionOperation({
        opId: opUnknown.operation.opId,
        fencingToken: opUnknown.fencing.token,
        expectedVersion: 2,
        toState: "OUTCOME_UNKNOWN",
      });

      store.close();

      const reopened = new SqlitePersistenceStore({ alias: "acme", dbPath });
      try {
        const report = reopened.inspectRecoveryState();
        expect(report.integrityOk).toBe(true);
        expect(report.quickCheck).toBe("ok");
        expect(report.schemaVersion).toBe(CURRENT_SCHEMA_VERSION);
        expect(report.currentFencingToken).toBe(4);
        expect(report.inFlightOperations.map((o: OperationRecord) => [o.opId, o.state])).toEqual([
          [opIntent.operation.opId, "INTENT_RECORDED"],
          [opInFlight.operation.opId, "IN_FLIGHT"],
          [opUnknown.operation.opId, "OUTCOME_UNKNOWN"],
        ]);
      } finally {
        reopened.close();
      }
    });
  });

  describe("Online backup and validated rollback-safe restore", () => {
    it("creates verified online backups and restores cleanly while preserving a pre-restore snapshot", async () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "live.sqlite");
      const backupPath = join(dir, "backups", "live.backup.sqlite");

      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });
      const op1 = store.beginOperationIntent({
        product: "ads",
        tool: "ads_mutate",
        summary: "Before backup",
      });

      const backupRes = await store.backup(backupPath);
      expect(backupRes.integrityOk).toBe(true);
      expect(backupRes.sizeBytes).toBeGreaterThan(0);
      expect(existsSync(backupPath)).toBe(true);

      // Perform additional writes after backup.
      const op2 = store.beginOperationIntent({
        product: "ads",
        tool: "ads_mutate",
        summary: "After backup",
      });
      expect(store.getCurrentFencingToken()).toBe(2);
      store.close();

      // Restore from backup.
      const restoreRes = await SqlitePersistenceStore.restoreFromBackup(backupPath, dbPath);
      expect(restoreRes.integrityOk).toBe(true);
      expect(restoreRes.schemaVersion).toBe(CURRENT_SCHEMA_VERSION);
      expect(restoreRes.preRestoreBackupPath).toBeTruthy();
      expect(existsSync(restoreRes.preRestoreBackupPath!)).toBe(true);

      const restored = new SqlitePersistenceStore({ alias: "acme", dbPath });
      try {
        expect(restored.getCurrentFencingToken()).toBe(1);
        expect(restored.getOperation(op1.operation.opId)).toBeDefined();
        expect(restored.getOperation(op2.operation.opId)).toBeUndefined();
      } finally {
        restored.close();
      }

      // Confirm pre-restore safety backup actually retained op2.
      const preRestoreStore = new SqlitePersistenceStore({
        alias: "acme",
        dbPath: restoreRes.preRestoreBackupPath!,
      });
      try {
        expect(preRestoreStore.getCurrentFencingToken()).toBe(2);
        expect(preRestoreStore.getOperation(op2.operation.opId)).toBeDefined();
      } finally {
        preRestoreStore.close();
      }
    });

    it("rejects corrupt or schema-incompatible backups without modifying the live database", async () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "live.sqlite");
      const corruptBackup = join(dir, "corrupt.backup.sqlite");
      const wrongSchemaBackup = join(dir, "wrong-schema.sqlite");

      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });
      const op1 = store.beginOperationIntent({
        product: "ads",
        tool: "ads_mutate",
        summary: "Protected live op",
      });
      store.close();

      // 1. Corrupt bytes backup
      writeFileSync(corruptBackup, Buffer.from("CORRUPTED_BACKUP_DATA_12345"));
      await expect(
        SqlitePersistenceStore.restoreFromBackup(corruptBackup, dbPath),
      ).rejects.toMatchObject({ code: "RESTORE_FAILED" });

      // 2. Valid SQLite DB missing schema_migrations
      const foreignDriver = new BetterSqlite3Driver({ filepath: wrongSchemaBackup });
      foreignDriver.exec(`CREATE TABLE unrelated (id INTEGER PRIMARY KEY);`);
      foreignDriver.close();

      await expect(
        SqlitePersistenceStore.restoreFromBackup(wrongSchemaBackup, dbPath),
      ).rejects.toMatchObject({ code: "RESTORE_FAILED" });

      // Live DB must be completely untouched.
      const stillLive = new SqlitePersistenceStore({ alias: "acme", dbPath });
      try {
        expect(stillLive.getOperation(op1.operation.opId)?.summary).toBe("Protected live op");
      } finally {
        stillLive.close();
      }
    });
  });

  describe("Non-destructive idempotent legacy JSONL import", () => {
    it("imports legacy JSONL entries idempotently, redacts secrets, skips malformed lines, and never modifies source JSONL", () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "migrated.sqlite");
      const jsonlPath = join(dir, "acme.jsonl");

      const rawAccessToken = "ya29.a0AfH6SM_LEGACY_SECRET_TOKEN_9876543210";
      const rawApiKey = "AIzaSyD_LEGACY_API_KEY_1234567890abcdef";
      const secretRef = { __secretRef: true, ref: "gcp-secret://projects/acme/secrets/gtm-api/versions/1", kind: "opaque_secret" };

      const lines = [
        JSON.stringify({
          id: "chg00001",
          at: "2026-01-10T10:00:00.000Z",
          account: "acme",
          product: "ads",
          tool: "ads_mutate",
          summary: "Pause campaign",
          before: [
            {
              entity: "campaign",
              resource_name: "customers/111/campaigns/222",
              values: { status: "ENABLED", tokenCount: 42 },
            },
          ],
        }),
        "{truncated-corrupt-json-line",
        JSON.stringify({
          id: "chg00002",
          at: "2026-01-11T10:00:00.000Z",
          account: "acme",
          product: "gtm",
          tool: "gtm_update_tag",
          summary: `Updated webhook with ${rawAccessToken}`,
          ops: [{ entity: "tag", operation: "update", resource: { apiKey: rawApiKey } }],
          before: [
            {
              entity: "tag",
              resource_name: "accounts/1/containers/2/workspaces/3/tags/4",
              values: { authRef: secretRef, keyword: "brand-term" },
            },
          ],
        }),
      ];
      writeFileSync(jsonlPath, lines.join("\n") + "\n", "utf8");
      const beforeHash = createHash("sha256").update(readFileSync(jsonlPath)).digest("hex");

      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });
      try {
        const firstImport = store.importLegacyJsonl(jsonlPath);
        expect(firstImport.totalLines).toBe(3);
        expect(firstImport.importedCount).toBe(2);
        expect(firstImport.alreadyImportedCount).toBe(0);
        expect(firstImport.skippedMalformedLines).toBe(1);
        expect(firstImport.malformedLineNumbers).toEqual([2]);
        expect(firstImport.redactedCount).toBe(1);
        expect(firstImport.sourceSha256).toBe(beforeHash);

        // Re-running import must be 100% idempotent.
        const secondImport = store.importLegacyJsonl(jsonlPath);
        expect(secondImport.importedCount).toBe(0);
        expect(secondImport.alreadyImportedCount).toBe(2);
        expect(secondImport.skippedMalformedLines).toBe(1);

        const ops = store.listOperations({ limit: 10 });
        expect(ops).toHaveLength(2);
        expect(ops.every((o) => o.state === "LEGACY_IMPORTED")).toBe(true);

        const gtmOp = ops.find((o) => o.product === "gtm")!;
        expect(gtmOp.redacted).toBe(true);
        expect(gtmOp.summary).not.toContain(rawAccessToken);
        const gtmSnaps = store.getSnapshots(gtmOp.opId);
        expect(gtmSnaps).toHaveLength(1);
        expect(gtmSnaps[0].containsRedacted).toBe(true);
        expect(gtmSnaps[0].values.keyword).toBe("brand-term");
        expect(gtmSnaps[0].values.authRef).toEqual(secretRef);
      } finally {
        store.close();
      }

      // Source JSONL must be byte-for-byte untouched.
      const afterHash = createHash("sha256").update(readFileSync(jsonlPath)).digest("hex");
      expect(afterHash).toBe(beforeHash);

      // Raw database bytes must not contain legacy secrets.
      const rawDbBytes = readFileSync(dbPath).toString("latin1");
      expect(rawDbBytes).not.toContain(rawAccessToken);
      expect(rawDbBytes).not.toContain(rawApiKey);
    });
  });

  describe("P3.1 secret redaction enforcement at persistence boundary", () => {
    it("redacts OAuth tokens, API keys, PEM keys, client secrets, URL secrets, and SDK errors before SQLite write while preserving benign fields and SecretRefs", () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "redacted.sqlite");

      const accessToken = "ya29.a0AfH6SM_LIVE_PERSISTENCE_TOKEN_SECRET_001";
      const refreshToken = "1//0g_LIVE_REFRESH_TOKEN_SECRET_VALUE_002";
      const apiKey = "AIzaSyA_LIVE_GOOGLE_API_KEY_SECRET_003xyz";
      const clientSecret = "GOCSPX-LiveClientSecretValue004";
      const pemKey =
        "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCtestsecret005\n-----END PRIVATE KEY-----";
      const oauthUrl = `https://oauth2.googleapis.com/callback?code=4/0A_SECRET_CODE_006&state=STATE_SECRET_007#access_token=${accessToken}`;
      const secretRef = { __secretRef: true, ref: "vault://ads/webhook-token", kind: "opaque_secret" };

      const hostilePayload: Record<string, unknown> = {
        tokenCount: 150,
        maxTokens: 4096,
        keyword: "running shoes",
        primaryKey: "cmp_001",
        dailyBudgetMicros: 50_000_000,
        client_secret: clientSecret,
        refresh_token: refreshToken,
        privateKey: pemKey,
        callbackUrl: oauthUrl,
        nested: { apiKey },
      };
      Object.defineProperty(hostilePayload, "explodingField", {
        enumerable: true,
        get() {
          throw new Error(`Getter leaked ${accessToken}`);
        },
      });

      const sdkError = Object.assign(new Error(`Google Ads request failed with ${accessToken}`), {
        response: {
          status: 401,
          headers: { authorization: `Bearer ${accessToken}` },
          data: { error_description: `Invalid refresh token ${refreshToken}`, client_secret: clientSecret },
        },
        config: {
          headers: { Authorization: `Bearer ${accessToken}` },
        },
      });

      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });
      let opId = "";
      try {
        const intent = store.beginOperationIntent({
          product: "ads",
          tool: "ads_mutate",
          summary: `Apply change using ${oauthUrl}`,
          requestPayload: hostilePayload,
          snapshots: [
            {
              entity: "campaign",
              resourceName: "customers/123/campaigns/789",
              values: {
                status: "ENABLED",
                tokenCount: 150,
                webhookSecret: secretRef,
                leakedHeader: `Bearer ${accessToken}`,
              },
            },
          ],
        });
        opId = intent.operation.opId;
        expect(intent.operation.redacted).toBe(true);
        expect(intent.snapshots).toHaveLength(1);
        expect(intent.snapshots[0].containsRedacted).toBe(true);

        const inFlight = store.transitionOperation({
          opId,
          fencingToken: intent.fencing.token,
          expectedVersion: 1,
          toState: "IN_FLIGHT",
          detail: { callback: oauthUrl },
        });
        const failed = store.transitionOperation({
          opId,
          fencingToken: intent.fencing.token,
          expectedVersion: inFlight.version,
          toState: "NOT_APPLIED",
          error: sdkError,
          resultPayload: { rawToken: accessToken, keyword: "running shoes" },
        });

        expect(failed.redacted).toBe(true);
        expect(failed.error?.redacted).toBe(true);

        // Benign marketing fields and valid SecretRef must remain intact.
        const req = failed.requestPayload as Record<string, unknown>;
        expect(req.tokenCount).toBe(150);
        expect(req.maxTokens).toBe(4096);
        expect(req.keyword).toBe("running shoes");
        expect(req.primaryKey).toBe("cmp_001");
        expect(req.dailyBudgetMicros).toBe(50_000_000);

        const snaps = store.getSnapshots(opId);
        expect(snaps[0].values.status).toBe("ENABLED");
        expect(snaps[0].values.tokenCount).toBe(150);
        expect(snaps[0].values.webhookSecret).toEqual(secretRef);

        const serializedAll = JSON.stringify({
          op: failed,
          events: store.listOperationEvents(opId),
          snaps,
        });
        for (const secret of [
          accessToken,
          refreshToken,
          apiKey,
          clientSecret,
          "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCtestsecret005",
          "4/0A_SECRET_CODE_006",
          "STATE_SECRET_007",
        ]) {
          expect(serializedAll).not.toContain(secret);
        }
      } finally {
        store.close();
      }

      // Inspect raw binary SQLite file bytes (and WAL if present) to guarantee zero raw secret persistence.
      const diskBuffers = [readFileSync(dbPath)];
      if (existsSync(`${dbPath}-wal`)) {
        diskBuffers.push(readFileSync(`${dbPath}-wal`));
      }
      const rawDiskText = Buffer.concat(diskBuffers).toString("latin1");
      for (const secret of [
        accessToken,
        refreshToken,
        apiKey,
        clientSecret,
        "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCtestsecret005",
        "4/0A_SECRET_CODE_006",
        "STATE_SECRET_007",
      ]) {
        expect(rawDiskText).not.toContain(secret);
      }
    });

    it("enforces review hardening: rejects secret identifiers, normalizes poisoned legacy timestamps, guards checkpoint/same-path restore/NaN limit, and enforces snapshot immutability", async () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "hardening.sqlite");
      const poisonedSecret = "ya29.a0AfH6SM_POISONED_AT_AND_ID_SECRET_999";

      // 1. Invalid alias error must never echo secret input.
      let aliasErrMsg = "";
      try {
        new SqlitePersistenceStore({ alias: poisonedSecret, dbPath });
      } catch (err) {
        aliasErrMsg = (err as Error).message;
      }
      expect(aliasErrMsg).not.toContain(poisonedSecret);

      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });
      try {
        // 2. Reject secret-bearing opId and idempotencyKey without bumping fencing_token.
        expect(() =>
          store.beginOperationIntent({
            opId: `op-${poisonedSecret}`,
            product: "ads",
            tool: "ads_mutate",
            summary: "Secret opId test",
          }),
        ).toThrowError(expect.objectContaining({ code: "REDACTION_FAILED" }));

        expect(() =>
          store.beginOperationIntent({
            idempotencyKey: `idem-${poisonedSecret}`,
            product: "ads",
            tool: "ads_mutate",
            summary: "Secret idempotencyKey test",
          }),
        ).toThrowError(expect.objectContaining({ code: "REDACTION_FAILED" }));
        expect(store.getCurrentFencingToken()).toBe(0);

        // 3. Runtime invalid checkpoint mode rejected.
        expect(() =>
          store.driver.checkpoint("PASSIVE); DROP TABLE operations; --" as unknown as "PASSIVE"),
        ).toThrowError(expect.objectContaining({ code: "INVALID_STATE_TRANSITION" }));

        // 4. Snapshots immutability triggers forbid UPDATE and DELETE.
        const created = store.beginOperationIntent({
          product: "ads",
          tool: "ads_mutate",
          summary: "Snapshot trigger test",
          snapshots: [
            {
              entity: "campaign",
              resourceName: "customers/1/campaigns/2",
              values: { status: "ENABLED" },
            },
          ],
        });
        expect(() =>
          store.driver.prepare(`UPDATE snapshots SET values_json = '{}' WHERE op_id = ?`).run(created.operation.opId),
        ).toThrow(/SNAPSHOTS_IMMUTABLE/);
        expect(() =>
          store.driver.prepare(`DELETE FROM snapshots WHERE op_id = ?`).run(created.operation.opId),
        ).toThrow(/SNAPSHOTS_IMMUTABLE/);

        // 5. listOperations handles NaN limit cleanly.
        expect(store.listOperations({ limit: Number.NaN })).toHaveLength(1);

        // 6. Legacy JSONL with secret-poisoned `at` timestamp never leaks raw secret.
        const jsonlPath = join(dir, "poisoned-at.jsonl");
        writeFileSync(
          jsonlPath,
          JSON.stringify({
            id: "poison01",
            at: poisonedSecret,
            account: "acme",
            product: "ads",
            tool: "ads_mutate",
            summary: "Legacy poisoned timestamp",
          }) + "\n",
          "utf8",
        );
        const imp = store.importLegacyJsonl(jsonlPath);
        expect(imp.importedCount).toBe(1);
        expect(imp.redactedCount).toBe(1);
        const importedOp = store.listOperations({ states: ["LEGACY_IMPORTED"] })[0];
        expect(importedOp.createdAt).toBe("1970-01-01T00:00:00.000Z");
        expect(importedOp.redacted).toBe(true);
      } finally {
        store.close();
      }

      // 7. Same-path restoreFromBackup fails closed without harming live DB.
      await expect(SqlitePersistenceStore.restoreFromBackup(dbPath, dbPath)).rejects.toMatchObject({
        code: "RESTORE_FAILED",
      });

      // Raw DB bytes must not contain poisonedSecret anywhere.
      const rawDisk = readFileSync(dbPath).toString("latin1");
      expect(rawDisk).not.toContain(poisonedSecret);
    });
  });

  describe("F-16: SQLite account isolation across shared database files", () => {
    it("isolates reads, transitions, snapshots, events, and recovery inspection between Store A (alpha) and Store B (beta)", () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "shared-isolation.sqlite");
      const storeA = new SqlitePersistenceStore({ alias: "alpha", dbPath });
      const storeB = new SqlitePersistenceStore({ alias: "beta", dbPath });

      try {
        const createdA = storeA.beginOperationIntent({
          opId: "op-alpha-001",
          product: "ads",
          tool: "ads_mutate",
          summary: "Alpha budget update",
          idempotencyKey: "idem-alpha-only",
          requestPayload: { campaignId: "1001" },
          snapshots: [
            {
              entity: "campaign",
              resourceName: "customers/100/campaigns/1001",
              values: { status: "ENABLED" },
            },
          ],
        });

        const baselineOpA = storeA.getOperation(createdA.operation.opId)!;
        const baselineEventsA = storeA.listOperationEvents(createdA.operation.opId);
        const baselineSnapsA = storeA.getSnapshots(createdA.operation.opId);
        expect(baselineOpA.account).toBe("alpha");
        expect(baselineEventsA).toHaveLength(1);
        expect(baselineSnapsA).toHaveLength(1);

        // 1. Store B cannot read Store A's operation or idempotency-key record.
        expect(storeB.getOperation(createdA.operation.opId)).toBeUndefined();
        expect(storeB.getOperationByIdempotencyKey("idem-alpha-only")).toBeUndefined();
        expect(storeB.listOperations()).toEqual([]);
        expect(storeB.listInFlightOperations()).toEqual([]);
        expect(storeB.inspectRecoveryState().inFlightOperations).toEqual([]);

        // 2. Store B cannot read Store A's events or snapshots.
        expect(storeB.listOperationEvents(createdA.operation.opId)).toEqual([]);
        expect(storeB.getSnapshots(createdA.operation.opId)).toEqual([]);

        // 3. Store B cannot transition Store A's operation even with valid opId, fencingToken, and expectedVersion.
        expect(() =>
          storeB.transitionOperation({
            opId: createdA.operation.opId,
            fencingToken: createdA.fencing.token,
            expectedVersion: createdA.operation.version,
            toState: "IN_FLIGHT",
            detail: { attemptedBy: "beta" },
          }),
        ).toThrowError(expect.objectContaining({ code: "NOT_FOUND" }));

        // 4. Store B cannot attach snapshots to Store A's operation even with valid opId, fencingToken, and expectedVersion.
        expect(() =>
          storeB.recordSnapshot({
            opId: createdA.operation.opId,
            fencingToken: createdA.fencing.token,
            expectedVersion: createdA.operation.version,
            entity: "campaign",
            resourceName: "customers/100/campaigns/1001",
            values: { status: "HIJACKED" },
          }),
        ).toThrowError(expect.objectContaining({ code: "NOT_FOUND" }));

        // 5. Store A's operation, events, and snapshots remain completely unchanged after every rejected Store B call.
        expect(storeA.getOperation(createdA.operation.opId)).toEqual(baselineOpA);
        expect(storeA.listOperationEvents(createdA.operation.opId)).toEqual(baselineEventsA);
        expect(storeA.getSnapshots(createdA.operation.opId)).toEqual(baselineSnapsA);

        // 6. SQL trigger prevents reassigning account ownership directly.
        expect(() =>
          storeA.driver
            .prepare(`UPDATE operations SET account = 'beta' WHERE op_id = ?`)
            .run(createdA.operation.opId),
        ).toThrow(/OPERATIONS_ACCOUNT_IMMUTABLE/);

        // 7. Existing same-account lifecycle continues to work normally for both Store A and Store B.
        const snapA = storeA.recordSnapshot({
          opId: createdA.operation.opId,
          fencingToken: createdA.fencing.token,
          expectedVersion: 1,
          entity: "campaign_budget",
          resourceName: "customers/100/campaignBudgets/2001",
          values: { amountMicros: 5_000_000 },
        });
        expect(snapA.operation.version).toBe(2);

        const inFlightA = storeA.transitionOperation({
          opId: createdA.operation.opId,
          fencingToken: createdA.fencing.token,
          expectedVersion: 2,
          toState: "IN_FLIGHT",
        });
        expect(inFlightA.state).toBe("IN_FLIGHT");

        const appliedA = storeA.transitionOperation({
          opId: createdA.operation.opId,
          fencingToken: createdA.fencing.token,
          expectedVersion: 3,
          toState: "APPLIED",
          resultPayload: { ok: true },
        });
        expect(appliedA.state).toBe("APPLIED");
        expect(storeA.listOperationEvents(createdA.operation.opId)).toHaveLength(4);
        expect(storeA.getSnapshots(createdA.operation.opId)).toHaveLength(2);
        // Store B still sees nothing for Store A's terminal operation.
        expect(storeB.getOperation(createdA.operation.opId)).toBeUndefined();
        expect(storeB.listOperationEvents(createdA.operation.opId)).toEqual([]);
        expect(storeB.getSnapshots(createdA.operation.opId)).toEqual([]);
      } finally {
        storeB.close({ checkpointOnClose: false });
        storeA.close();
      }
    });

    it("enforces account-scoped idempotency keys and rejects cross-account duplicate opIds without leaking data", () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "shared-keys.sqlite");
      const storeA = new SqlitePersistenceStore({ alias: "alpha", dbPath });
      const storeB = new SqlitePersistenceStore({ alias: "beta", dbPath });

      try {
        // 1. Both accounts can independently use the same idempotencyKey without colliding.
        const opA = storeA.beginOperationIntent({
          opId: "op-0001-shared-idem",
          product: "ads",
          tool: "ads_mutate",
          summary: "Alpha confidential campaign update",
          idempotencyKey: "shared-idem-key",
        });
        const opB = storeB.beginOperationIntent({
          opId: "op-0002-shared-idem",
          product: "gtm",
          tool: "gtm_publish",
          summary: "Beta op",
          idempotencyKey: "shared-idem-key",
        });

        expect(storeA.getOperationByIdempotencyKey("shared-idem-key")?.opId).toBe(opA.operation.opId);
        expect(storeA.getOperationByIdempotencyKey("shared-idem-key")?.account).toBe("alpha");
        expect(storeB.getOperationByIdempotencyKey("shared-idem-key")?.opId).toBe(opB.operation.opId);
        expect(storeB.getOperationByIdempotencyKey("shared-idem-key")?.account).toBe("beta");

        // 2. Same-account duplicate idempotencyKey is rejected and references only that account's opId.
        let dupA: unknown;
        try {
          storeA.beginOperationIntent({
            product: "ads",
            tool: "ads_mutate",
            summary: "Alpha dup",
            idempotencyKey: "shared-idem-key",
          });
        } catch (err) {
          dupA = err;
        }
        expect(dupA).toBeInstanceOf(PersistenceError);
        expect((dupA as PersistenceError).code).toBe("DUPLICATE_OPERATION");
        expect((dupA as PersistenceError).details?.existingOpId).toBe(opA.operation.opId);

        let dupB: unknown;
        try {
          storeB.beginOperationIntent({
            product: "gtm",
            tool: "gtm_publish",
            summary: "Beta dup",
            idempotencyKey: "shared-idem-key",
          });
        } catch (err) {
          dupB = err;
        }
        expect(dupB).toBeInstanceOf(PersistenceError);
        expect((dupB as PersistenceError).code).toBe("DUPLICATE_OPERATION");
        expect((dupB as PersistenceError).details?.existingOpId).toBe(opB.operation.opId);

        // 3. Duplicate opId across accounts is rejected by PRIMARY KEY semantics without mutating A or advancing fencing token.
        const tokenBeforeDupOp = storeA.getCurrentFencingToken();
        let dupOpErr: unknown;
        try {
          storeB.beginOperationIntent({
            opId: opA.operation.opId,
            product: "gtm",
            tool: "gtm_publish",
            summary: "Beta colliding opId",
          });
        } catch (err) {
          dupOpErr = err;
        }
        expect(dupOpErr).toBeInstanceOf(PersistenceError);
        expect((dupOpErr as PersistenceError).code).toBe("DUPLICATE_OPERATION");
        expect((dupOpErr as Error).message).not.toContain("alpha");
        expect((dupOpErr as Error).message).not.toContain("Alpha confidential");
        expect(storeA.getCurrentFencingToken()).toBe(tokenBeforeDupOp);
        expect(storeA.getOperation(opA.operation.opId)?.summary).toBe("Alpha confidential campaign update");

        // 4. Multiple NULL idempotency keys remain permitted for each account.
        const nullB1 = storeB.beginOperationIntent({ product: "ga4", tool: "ga4_set_key_event", summary: "Null idem 1" });
        const nullB2 = storeB.beginOperationIntent({ product: "ga4", tool: "ga4_set_key_event", summary: "Null idem 2" });
        expect(nullB1.operation.opId).not.toBe(nullB2.operation.opId);
      } finally {
        storeB.close({ checkpointOnClose: false });
        storeA.close();
      }
    });

    it("migrates an existing v1 SQLite database to v2 atomically while preserving rows, triggers, and foreign keys", () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "legacy-v1.sqlite");

      // Build a genuine v1 schema database with pre-existing alpha operation, event, and snapshot.
      const v1Driver = new BetterSqlite3Driver({ filepath: dbPath });
      try {
        v1Driver.exec(`
          CREATE TABLE schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
          );
          CREATE TABLE fencing_state (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            current_token INTEGER NOT NULL DEFAULT 0 CHECK (current_token >= 0),
            updated_at TEXT NOT NULL
          );
          CREATE TABLE operations (
            op_id TEXT PRIMARY KEY,
            account TEXT NOT NULL,
            product TEXT NOT NULL CHECK (product IN ('ads', 'gtm', 'ga4')),
            tool TEXT NOT NULL,
            summary TEXT NOT NULL,
            state TEXT NOT NULL,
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
          CREATE TABLE operation_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            op_id TEXT NOT NULL REFERENCES operations(op_id) ON DELETE RESTRICT,
            fencing_token INTEGER NOT NULL CHECK (fencing_token >= 0),
            from_state TEXT,
            to_state TEXT NOT NULL,
            event_type TEXT NOT NULL,
            detail_json TEXT,
            created_at TEXT NOT NULL
          );
          CREATE TABLE snapshots (
            snapshot_id INTEGER PRIMARY KEY AUTOINCREMENT,
            op_id TEXT NOT NULL REFERENCES operations(op_id) ON DELETE RESTRICT,
            entity TEXT NOT NULL,
            resource_name TEXT NOT NULL,
            values_json TEXT NOT NULL,
            contains_redacted INTEGER NOT NULL DEFAULT 0 CHECK (contains_redacted IN (0, 1)),
            created_at TEXT NOT NULL
          );
          INSERT INTO schema_migrations VALUES (1, 'initial_p3_2_1_persistence_core', '2026-01-01T00:00:00.000Z');
          INSERT INTO fencing_state VALUES (1, 1, '2026-01-01T00:00:00.000Z');
          INSERT INTO operations VALUES (
            'v1-op-alpha', 'alpha', 'ads', 'ads_mutate', 'Existing v1 op', 'APPLIED',
            1, 2, 'shared-v1-idem', '{"a":1}', '{"ok":true}', NULL, 0,
            '2026-01-01T00:00:00.000Z', '2026-01-01T00:01:00.000Z'
          );
          INSERT INTO operation_events (op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at)
          VALUES ('v1-op-alpha', 1, NULL, 'APPLIED', 'V1_APPLIED', NULL, '2026-01-01T00:01:00.000Z');
          INSERT INTO snapshots (op_id, entity, resource_name, values_json, contains_redacted, created_at)
          VALUES ('v1-op-alpha', 'campaign', 'customers/1/campaigns/1', '{"status":"ENABLED"}', 0, '2026-01-01T00:00:00.000Z');
        `);
      } finally {
        v1Driver.close();
      }

      // Opening with SqlitePersistenceStore migrates v1 -> v2 cleanly.
      const storeA = new SqlitePersistenceStore({ alias: "alpha", dbPath });
      const storeB = new SqlitePersistenceStore({ alias: "beta", dbPath });
      try {
        expect(storeA.schemaVersion).toBe(2);
        expect(Number(storeA.driver.pragma("foreign_keys", { simple: true }))).toBe(1);
        expect(String(storeA.driver.pragma("integrity_check", { simple: true }))).toBe("ok");

        // Pre-existing v1 data is preserved for alpha and hidden from beta.
        expect(storeA.getOperation("v1-op-alpha")?.summary).toBe("Existing v1 op");
        expect(storeA.listOperationEvents("v1-op-alpha")).toHaveLength(1);
        expect(storeA.getSnapshots("v1-op-alpha")).toHaveLength(1);
        expect(storeB.getOperation("v1-op-alpha")).toBeUndefined();
        expect(storeB.getOperationByIdempotencyKey("shared-v1-idem")).toBeUndefined();

        // After v2 migration, beta can independently use the same idempotency key.
        const betaOp = storeB.beginOperationIntent({
          product: "gtm",
          tool: "gtm_publish",
          summary: "Beta reuses v1 idem key under its own account",
          idempotencyKey: "shared-v1-idem",
        });
        expect(betaOp.operation.account).toBe("beta");
        expect(storeB.getOperationByIdempotencyKey("shared-v1-idem")?.opId).toBe(betaOp.operation.opId);
        expect(storeA.getOperationByIdempotencyKey("shared-v1-idem")?.opId).toBe("v1-op-alpha");

        // Terminal immutability trigger and FK enforcement remain active after migration.
        expect(() =>
          storeA.driver.prepare(`UPDATE operations SET state = 'IN_FLIGHT' WHERE op_id = 'v1-op-alpha'`).run(),
        ).toThrowError(expect.objectContaining({ code: "TERMINAL_IMMUTABLE" }));
        expect(() =>
          storeA.driver
            .prepare(
              `INSERT INTO operation_events (op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at)
               VALUES ('nonexistent-op', 1, NULL, 'IN_FLIGHT', 'BAD_FK', NULL, '2026-01-01T00:00:00.000Z')`,
            )
            .run(),
        ).toThrow(/FOREIGN KEY/i);
      } finally {
        storeB.close({ checkpointOnClose: false });
        storeA.close();
      }
    });

    it("rolls back v1 -> v2 migration atomically on injected failure after operations rebuild, restores PRAGMA foreign_keys, preserves v1 data/schema, and retries cleanly", () => {
      for (const initialFk of [1, 0] as const) {
        const dir = makeTempDir();
        const dbPath = join(dir, `v1-fail-fk${initialFk}.sqlite`);

        // 1. Seed a valid v1 schema database with existing operation, event, and snapshot.
        const seedDriver = new BetterSqlite3Driver({ filepath: dbPath });
        try {
          seedDriver.exec(`
            CREATE TABLE schema_migrations (
              version INTEGER PRIMARY KEY,
              name TEXT NOT NULL,
              applied_at TEXT NOT NULL
            );
            CREATE TABLE fencing_state (
              singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
              current_token INTEGER NOT NULL DEFAULT 0 CHECK (current_token >= 0),
              updated_at TEXT NOT NULL
            );
            CREATE TABLE operations (
              op_id TEXT PRIMARY KEY,
              account TEXT NOT NULL,
              product TEXT NOT NULL CHECK (product IN ('ads', 'gtm', 'ga4')),
              tool TEXT NOT NULL,
              summary TEXT NOT NULL,
              state TEXT NOT NULL,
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
            CREATE TABLE operation_events (
              event_id INTEGER PRIMARY KEY AUTOINCREMENT,
              op_id TEXT NOT NULL REFERENCES operations(op_id) ON DELETE RESTRICT,
              fencing_token INTEGER NOT NULL CHECK (fencing_token >= 0),
              from_state TEXT,
              to_state TEXT NOT NULL,
              event_type TEXT NOT NULL,
              detail_json TEXT,
              created_at TEXT NOT NULL
            );
            CREATE TABLE snapshots (
              snapshot_id INTEGER PRIMARY KEY AUTOINCREMENT,
              op_id TEXT NOT NULL REFERENCES operations(op_id) ON DELETE RESTRICT,
              entity TEXT NOT NULL,
              resource_name TEXT NOT NULL,
              values_json TEXT NOT NULL,
              contains_redacted INTEGER NOT NULL DEFAULT 0 CHECK (contains_redacted IN (0, 1)),
              created_at TEXT NOT NULL
            );
            INSERT INTO schema_migrations VALUES (1, 'initial_p3_2_1_persistence_core', '2026-01-01T00:00:00.000Z');
            INSERT INTO fencing_state VALUES (1, 1, '2026-01-01T00:00:00.000Z');
            INSERT INTO operations VALUES (
              'v1-op-rollback', 'alpha', 'ads', 'ads_mutate', 'Preserved v1 op', 'APPLIED',
              1, 2, 'v1-rollback-idem', '{"k":1}', '{"ok":true}', NULL, 0,
              '2026-01-01T00:00:00.000Z', '2026-01-01T00:01:00.000Z'
            );
            INSERT INTO operation_events (op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at)
            VALUES ('v1-op-rollback', 1, NULL, 'APPLIED', 'V1_EVENT', NULL, '2026-01-01T00:01:00.000Z');
            INSERT INTO snapshots (op_id, entity, resource_name, values_json, contains_redacted, created_at)
            VALUES ('v1-op-rollback', 'campaign', 'customers/1/campaigns/9', '{"status":"ENABLED"}', 0, '2026-01-01T00:00:00.000Z');
          `);
        } finally {
          seedDriver.close();
        }

        // 2. Open driver with configured initial foreign_keys state and inject a crash strictly AFTER operations_v2 rebuild runs.
        const realDriver = new BetterSqlite3Driver({ filepath: dbPath });
        let rebuildExecutedBeforeFault = false;
        try {
          realDriver.pragma(initialFk === 1 ? "foreign_keys = ON" : "foreign_keys = OFF");
          expect(Number(realDriver.pragma("foreign_keys", { simple: true }))).toBe(initialFk);

          const faultyDriver: SqliteDriver = {
            get filepath() { return realDriver.filepath; },
            get open() { return realDriver.open; },
            get inTransaction() { return realDriver.inTransaction; },
            prepare: (sql) => realDriver.prepare(sql),
            pragma: (source, options) => realDriver.pragma(source, options),
            transactionImmediate: (fn) => realDriver.transactionImmediate(fn),
            backup: (dest) => realDriver.backup(dest),
            checkpoint: (mode) => realDriver.checkpoint(mode),
            enforceFilePermissions: () => realDriver.enforceFilePermissions(),
            close: (opts) => realDriver.close(opts),
            exec(sql: string) {
              realDriver.exec(sql);
              if (sql.includes("CREATE TABLE operations_v2")) {
                // Verify the rebuild actually ran inside the open BEGIN IMMEDIATE transaction before injecting failure.
                expect(realDriver.inTransaction).toBe(true);
                const rebuiltDdl = realDriver
                  .prepare<{ sql: string }>(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'operations'`)
                  .get()?.sql ?? "";
                expect(rebuiltDdl).toContain("UNIQUE (account, idempotency_key)");
                rebuildExecutedBeforeFault = true;
                throw new Error("SIMULATED_MIGRATION_CRASH_AFTER_REBUILD");
              }
            },
          };

          expect(() => applySchemaMigrations(faultyDriver)).toThrow("SIMULATED_MIGRATION_CRASH_AFTER_REBUILD");
          expect(rebuildExecutedBeforeFault).toBe(true);

          // 3. Verify complete rollback, intact v1 data/schema, no version 2 record, no operations_v2 leftover, and restored PRAGMA foreign_keys.
          expect(realDriver.inTransaction).toBe(false);
          expect(Number(realDriver.pragma("foreign_keys", { simple: true }))).toBe(initialFk);
          expect(getSchemaVersion(realDriver)).toBe(1);
          expect(
            realDriver.prepare<{ version: number }>(`SELECT version FROM schema_migrations ORDER BY version ASC`).all(),
          ).toEqual([{ version: 1 }]);
          expect(
            realDriver.prepare<{ name: string }>(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'operations_v2'`).get(),
          ).toBeUndefined();
          const postRollbackDdl = realDriver
            .prepare<{ sql: string }>(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'operations'`)
            .get()?.sql ?? "";
          expect(postRollbackDdl).toContain("idempotency_key TEXT UNIQUE");
          expect(postRollbackDdl).not.toContain("UNIQUE (account, idempotency_key)");
          expect(
            realDriver.prepare<{ op_id: string; summary: string }>(`SELECT op_id, summary FROM operations`).all(),
          ).toEqual([{ op_id: "v1-op-rollback", summary: "Preserved v1 op" }]);
          expect(
            realDriver.prepare<{ op_id: string; event_type: string }>(`SELECT op_id, event_type FROM operation_events`).all(),
          ).toEqual([{ op_id: "v1-op-rollback", event_type: "V1_EVENT" }]);
          expect(
            realDriver.prepare<{ op_id: string; entity: string }>(`SELECT op_id, entity FROM snapshots`).all(),
          ).toEqual([{ op_id: "v1-op-rollback", entity: "campaign" }]);
          expect(String(realDriver.pragma("integrity_check", { simple: true }))).toBe("ok");
        } finally {
          realDriver.close();
        }

        // 4. Reopening the database and retrying migration succeeds cleanly without data loss or schema artifacts.
        const storeA = new SqlitePersistenceStore({ alias: "alpha", dbPath });
        const storeB = new SqlitePersistenceStore({ alias: "beta", dbPath });
        try {
          expect(storeA.schemaVersion).toBe(2);
          expect(Number(storeA.driver.pragma("foreign_keys", { simple: true }))).toBe(1);
          expect(String(storeA.driver.pragma("integrity_check", { simple: true }))).toBe("ok");
          expect(
            storeA.driver.prepare<{ name: string }>(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'operations_v2'`).get(),
          ).toBeUndefined();
          expect(storeA.getOperation("v1-op-rollback")?.summary).toBe("Preserved v1 op");
          expect(storeA.listOperationEvents("v1-op-rollback")).toHaveLength(1);
          expect(storeA.getSnapshots("v1-op-rollback")).toHaveLength(1);
          expect(storeB.getOperation("v1-op-rollback")).toBeUndefined();

          const retryBeta = storeB.beginOperationIntent({
            product: "gtm",
            tool: "gtm_publish",
            summary: "Beta op after retried migration",
            idempotencyKey: "v1-rollback-idem",
          });
          expect(retryBeta.operation.account).toBe("beta");
        } finally {
          storeB.close({ checkpointOnClose: false });
          storeA.close();
        }
      }
    });

    it("rolls back v1 -> v2 migration atomically when PRAGMA foreign_key_check detects violations after rebuild, restores foreign_keys, and succeeds after repair", () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "v1-fk-violation.sqlite");

      const seedDriver = new BetterSqlite3Driver({ filepath: dbPath });
      try {
        seedDriver.pragma("foreign_keys = OFF");
        seedDriver.exec(`
          CREATE TABLE schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
          );
          CREATE TABLE fencing_state (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            current_token INTEGER NOT NULL DEFAULT 0 CHECK (current_token >= 0),
            updated_at TEXT NOT NULL
          );
          CREATE TABLE operations (
            op_id TEXT PRIMARY KEY,
            account TEXT NOT NULL,
            product TEXT NOT NULL CHECK (product IN ('ads', 'gtm', 'ga4')),
            tool TEXT NOT NULL,
            summary TEXT NOT NULL,
            state TEXT NOT NULL,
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
          CREATE TABLE operation_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            op_id TEXT NOT NULL REFERENCES operations(op_id) ON DELETE RESTRICT,
            fencing_token INTEGER NOT NULL CHECK (fencing_token >= 0),
            from_state TEXT,
            to_state TEXT NOT NULL,
            event_type TEXT NOT NULL,
            detail_json TEXT,
            created_at TEXT NOT NULL
          );
          CREATE TABLE snapshots (
            snapshot_id INTEGER PRIMARY KEY AUTOINCREMENT,
            op_id TEXT NOT NULL REFERENCES operations(op_id) ON DELETE RESTRICT,
            entity TEXT NOT NULL,
            resource_name TEXT NOT NULL,
            values_json TEXT NOT NULL,
            contains_redacted INTEGER NOT NULL DEFAULT 0 CHECK (contains_redacted IN (0, 1)),
            created_at TEXT NOT NULL
          );
          INSERT INTO schema_migrations VALUES (1, 'initial_p3_2_1_persistence_core', '2026-01-01T00:00:00.000Z');
          INSERT INTO fencing_state VALUES (1, 1, '2026-01-01T00:00:00.000Z');
          INSERT INTO operations VALUES (
            'v1-op-valid', 'alpha', 'ads', 'ads_mutate', 'Valid v1 op', 'APPLIED',
            1, 2, 'v1-fk-idem', NULL, NULL, NULL, 0,
            '2026-01-01T00:00:00.000Z', '2026-01-01T00:01:00.000Z'
          );
          INSERT INTO operation_events (op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at)
          VALUES ('v1-op-valid', 1, NULL, 'APPLIED', 'VALID_EVENT', NULL, '2026-01-01T00:01:00.000Z');
          INSERT INTO operation_events (op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at)
          VALUES ('missing-parent-op', 1, NULL, 'IN_FLIGHT', 'ORPHAN_EVENT', NULL, '2026-01-01T00:02:00.000Z');
          INSERT INTO snapshots (op_id, entity, resource_name, values_json, contains_redacted, created_at)
          VALUES ('v1-op-valid', 'campaign', 'customers/1/campaigns/2', '{"status":"ENABLED"}', 0, '2026-01-01T00:00:00.000Z');
        `);
      } finally {
        seedDriver.close();
      }

      const driver = new BetterSqlite3Driver({ filepath: dbPath });
      try {
        expect(Number(driver.pragma("foreign_keys", { simple: true }))).toBe(1);
        expect(() => applySchemaMigrations(driver)).toThrowError(
          expect.objectContaining({ code: "MIGRATION_FAILED" }),
        );

        // Transaction rolled back completely; PRAGMA foreign_keys restored to ON; schema stays at v1 cleanly.
        expect(driver.inTransaction).toBe(false);
        expect(Number(driver.pragma("foreign_keys", { simple: true }))).toBe(1);
        expect(getSchemaVersion(driver)).toBe(1);
        expect(
          driver.prepare<{ version: number }>(`SELECT version FROM schema_migrations ORDER BY version ASC`).all(),
        ).toEqual([{ version: 1 }]);
        expect(
          driver.prepare<{ name: string }>(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'operations_v2'`).get(),
        ).toBeUndefined();
        expect(
          driver.prepare<{ op_id: string }>(`SELECT op_id FROM operations`).all(),
        ).toEqual([{ op_id: "v1-op-valid" }]);
        expect(
          driver.prepare<{ op_id: string }>(`SELECT op_id FROM snapshots`).all(),
        ).toEqual([{ op_id: "v1-op-valid" }]);

        // Repair the corrupt orphan row and verify retry succeeds cleanly.
        driver.prepare(`DELETE FROM operation_events WHERE op_id = 'missing-parent-op'`).run();
      } finally {
        driver.close();
      }

      const retried = new SqlitePersistenceStore({ alias: "alpha", dbPath });
      try {
        expect(retried.schemaVersion).toBe(2);
        expect(Number(retried.driver.pragma("foreign_keys", { simple: true }))).toBe(1);
        expect(String(retried.driver.pragma("integrity_check", { simple: true }))).toBe("ok");
        expect(
          retried.driver.prepare<{ name: string }>(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'operations_v2'`).get(),
        ).toBeUndefined();
        expect(retried.getOperation("v1-op-valid")?.summary).toBe("Valid v1 op");
        expect(retried.listOperationEvents("v1-op-valid")).toHaveLength(1);
        expect(retried.getSnapshots("v1-op-valid")).toHaveLength(1);
      } finally {
        retried.close();
      }
    });
  });
});
