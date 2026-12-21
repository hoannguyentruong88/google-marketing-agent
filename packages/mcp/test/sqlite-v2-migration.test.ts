import { afterEach, describe, expect, it } from "vitest";
import { execFile } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { BetterSqlite3Driver } from "../src/core/persistence/sqlite-driver.js";
import {
  CURRENT_SCHEMA_VERSION,
  MIGRATIONS,
  applySchemaMigrations,
  getSchemaVersion,
  type SchemaMigration,
} from "../src/core/persistence/schema.js";
import { SqlitePersistenceStore } from "../src/core/persistence/sqlite-store.js";
import {
  ALLOWED_STATE_TRANSITIONS,
  PersistenceError,
  TERMINAL_OPERATION_STATES,
} from "../src/core/persistence/types.js";

const execFileAsync = promisify(execFile);
const MCP_PACKAGE_DIR = resolve(fileURLToPath(new URL("..", import.meta.url)));
const STORE_MODULE_URL = pathToFileURL(
  resolve(MCP_PACKAGE_DIR, "src/core/persistence/sqlite-store.ts"),
).href;
const ORCHESTRATOR_MODULE_URL = pathToFileURL(
  resolve(MCP_PACKAGE_DIR, "src/core/execution/orchestrator.ts"),
).href;
const tempDirs: string[] = [];

function makeTempDir(prefix = "gma-p3221-v2-"): string {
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
      // Best-effort temp cleanup.
    }
  }
});

describe("P3.2.2.1 SQLite Schema v1 -> v2 migration and per-step invariants", () => {
  it("migrates an empty v1 database cleanly to v2 with all expected tables, indexes, triggers, and foreign keys", () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "empty-v1.sqlite");

    // Create authentic v1 database first.
    const v1Driver = new BetterSqlite3Driver({ filepath: dbPath });
    try {
      const v1 = applySchemaMigrations(v1Driver, { targetVersion: 1 });
      expect(v1).toBe(1);
      expect(getSchemaVersion(v1Driver)).toBe(1);
    } finally {
      v1Driver.close();
    }

    // Open with SqlitePersistenceStore to trigger v1 -> v2 migration.
    const store = new SqlitePersistenceStore({ alias: "acme", dbPath });
    try {
      expect(store.schemaVersion).toBe(CURRENT_SCHEMA_VERSION);
      expect(CURRENT_SCHEMA_VERSION).toBe(2);
      expect(Number(store.driver.pragma("foreign_keys", { simple: true }))).toBe(1);
      expect(store.driver.pragma<unknown[]>("foreign_key_check")).toEqual([]);
      expect(String(store.driver.pragma("integrity_check", { simple: true }))).toBe("ok");

      const tables = store.driver
        .prepare<{ name: string }>(`SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name`)
        .all()
        .map((r) => r.name);
      for (const expected of [
        "fencing_state",
        "operation_events",
        "operation_steps",
        "operations",
        "schema_migrations",
        "snapshots",
      ]) {
        expect(tables).toContain(expected);
      }

      const indexes = store.driver
        .prepare<{ name: string }>(`SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE 'idx_%'`)
        .all()
        .map((r) => r.name);
      for (const idx of [
        "idx_operations_account_created",
        "idx_operations_state",
        "idx_operation_events_op",
        "idx_snapshots_op",
        "idx_operation_steps_state",
      ]) {
        expect(indexes).toContain(idx);
      }

      const triggers = store.driver
        .prepare<{ name: string }>(`SELECT name FROM sqlite_master WHERE type = 'trigger'`)
        .all()
        .map((r) => r.name);
      for (const trg of [
        "trg_operations_terminal_immutable",
        "trg_operations_no_delete",
        "trg_operation_events_no_update",
        "trg_operation_events_no_delete",
        "trg_snapshots_no_update",
        "trg_snapshots_no_delete",
        "trg_operation_steps_attempt_monotonic",
        "trg_operation_steps_terminal_immutable",
        "trg_operation_steps_no_delete",
      ]) {
        expect(triggers).toContain(trg);
      }
    } finally {
      store.close();
    }

    // Reopen already-v2 database is strictly idempotent.
    const reopened = new SqlitePersistenceStore({ alias: "acme", dbPath });
    try {
      expect(reopened.schemaVersion).toBe(2);
      const versions = reopened.driver
        .prepare<{ version: number }>(`SELECT version FROM schema_migrations ORDER BY version ASC`)
        .all()
        .map((r) => r.version);
      expect(versions).toEqual([1, 2]);
    } finally {
      reopened.close();
    }
  });

  it("preserves all populated v1 records across multiple accounts, events, snapshots, and terminal/non-terminal states", () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "populated-v1.sqlite");

    const v1Driver = new BetterSqlite3Driver({ filepath: dbPath });
    try {
      applySchemaMigrations(v1Driver, { targetVersion: 1 });
      v1Driver.transactionImmediate(() => {
        v1Driver
          .prepare(`UPDATE fencing_state SET current_token = 5, updated_at = ? WHERE singleton = 1`)
          .run("2026-12-20T00:10:00.000Z");

        const insertOp = v1Driver.prepare(`
          INSERT INTO operations (
            op_id, account, product, tool, summary, state,
            fencing_token, version, idempotency_key,
            request_payload_json, result_payload_json, error_json,
            redacted, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);
        insertOp.run(
          "v1-op-applied",
          "acme",
          "ads",
          "ads_update_budget",
          "Update budget",
          "APPLIED",
          1,
          3,
          "idem-v1-1",
          '{"dailyBudget":50}',
          '{"resource":"customers/1/campaignBudgets/9"}',
          null,
          0,
          "2026-12-20T00:01:00.000Z",
          "2026-12-20T00:01:05.000Z",
        );
        insertOp.run(
          "v1-op-unknown",
          "acme",
          "gtm",
          "gtm_publish",
          "Publish v2",
          "OUTCOME_UNKNOWN",
          2,
          2,
          "idem-v1-2",
          '{"name":"v2"}',
          null,
          '{"message":"timeout","redacted":false,"failedClosed":false,"findingCount":0}',
          0,
          "2026-12-20T00:02:00.000Z",
          "2026-12-20T00:02:10.000Z",
        );
        insertOp.run(
          "v1-op-other-account",
          "beta",
          "ga4",
          "ga4_set_key_event",
          "Create lead event",
          "LEGACY_IMPORTED",
          0,
          1,
          null,
          '{"eventName":"lead"}',
          null,
          null,
          1,
          "2026-12-20T00:03:00.000Z",
          "2026-12-20T00:03:00.000Z",
        );

        v1Driver
          .prepare(`
            INSERT INTO operation_events (op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
          `)
          .run("v1-op-applied", 1, null, "INTENT_RECORDED", "INTENT_RECORDED", null, "2026-12-20T00:01:00.000Z");
        v1Driver
          .prepare(`
            INSERT INTO operation_events (op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
          `)
          .run("v1-op-applied", 1, "IN_FLIGHT", "APPLIED", "STATE_APPLIED", '{"ok":true}', "2026-12-20T00:01:05.000Z");

        v1Driver
          .prepare(`
            INSERT INTO snapshots (op_id, entity, resource_name, values_json, contains_redacted, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
          `)
          .run("v1-op-applied", "campaign_budget", "customers/1/campaignBudgets/9", '{"amount_micros":40000000}', 0, "2026-12-20T00:01:00.000Z");
      });
    } finally {
      v1Driver.close();
    }

    const store = new SqlitePersistenceStore({ alias: "acme", dbPath });
    try {
      expect(store.schemaVersion).toBe(2);
      expect(store.getCurrentFencingToken()).toBe(5);
      expect(store.driver.pragma<unknown[]>("foreign_key_check")).toEqual([]);
      expect(String(store.driver.pragma("integrity_check", { simple: true }))).toBe("ok");

      const op1 = store.getOperation("v1-op-applied")!;
      expect(op1.state).toBe("APPLIED");
      expect(op1.version).toBe(3);
      expect(op1.providerRequestId).toBeNull();
      expect(op1.requestPayload).toEqual({ dailyBudget: 50 });

      const op2 = store.getOperation("v1-op-unknown")!;
      expect(op2.state).toBe("OUTCOME_UNKNOWN");

      const op3 = store.getOperation("v1-op-other-account")!;
      expect(op3.account).toBe("beta");
      expect(op3.state).toBe("LEGACY_IMPORTED");
      expect(op3.redacted).toBe(true);

      expect(store.listOperationEvents("v1-op-applied")).toHaveLength(2);
      expect(store.getSnapshots("v1-op-applied")).toHaveLength(1);

      // Historical immutability triggers remain intact after migration.
      expect(() =>
        store.driver.prepare(`UPDATE operations SET state = 'IN_FLIGHT' WHERE op_id = 'v1-op-applied'`).run(),
      ).toThrowError(expect.objectContaining({ code: "TERMINAL_IMMUTABLE" }));
      expect(() =>
        store.driver.prepare(`DELETE FROM operation_events WHERE op_id = 'v1-op-applied'`).run(),
      ).toThrow(/OPERATION_EVENTS_IMMUTABLE/);
      expect(() =>
        store.driver.prepare(`DELETE FROM snapshots WHERE op_id = 'v1-op-applied'`).run(),
      ).toThrow(/SNAPSHOTS_IMMUTABLE/);

      // Account-scoped UNIQUE(account, idempotency_key) is active on migrated v1 -> v2 DB:
      // acme cannot reuse idem-v1-1, while beta can create its own idem-v1-1 independently.
      expect(() =>
        store.beginOperationIntent({
          product: "ads",
          tool: "ads_update_budget",
          summary: "Duplicate migrated acme key",
          idempotencyKey: "idem-v1-1",
        }),
      ).toThrowError(expect.objectContaining({ code: "DUPLICATE_OPERATION" }));

      const betaStore = new SqlitePersistenceStore({ alias: "beta", dbPath });
      try {
        const betaMigratedOp = betaStore.beginOperationIntent({
          product: "ads",
          tool: "ads_update_budget",
          summary: "Independent beta key on migrated v2 DB",
          idempotencyKey: "idem-v1-1",
        });
        expect(betaMigratedOp.operation.account).toBe("beta");
        expect(betaMigratedOp.operation.idempotencyKey).toBe("idem-v1-1");
        expect(store.getOperationByIdempotencyKey("idem-v1-1")?.opId).toBe("v1-op-applied");
        expect(betaStore.getOperationByIdempotencyKey("idem-v1-1")?.opId).toBe(
          betaMigratedOp.operation.opId,
        );
      } finally {
        betaStore.close({ checkpointOnClose: false });
      }
    } finally {
      store.close();
    }
  });

  it("rolls back a failed v2 migration cleanly, restores foreign_keys=ON, and allows subsequent retry", () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "retry-migration.sqlite");

    const driver = new BetterSqlite3Driver({ filepath: dbPath });
    try {
      applySchemaMigrations(driver, { targetVersion: 1 });
      driver
        .prepare(`
          INSERT INTO operations (
            op_id, account, product, tool, summary, state,
            fencing_token, version, created_at, updated_at
          ) VALUES ('keep-me', 'acme', 'ads', 'ads_mutate', 'survives rollback', 'APPLIED', 1, 1, '2026-12-20T00:00:00.000Z', '2026-12-20T00:00:00.000Z')
        `)
        .run();

      const failingMigrations: SchemaMigration[] = [
        MIGRATIONS[0],
        {
          version: 2,
          name: "simulated_failing_v2",
          requiresForeignKeysOff: true,
          up: (d) => {
            d.exec(`CREATE TABLE temp_partial_should_rollback (id INTEGER PRIMARY KEY);`);
            throw new Error("SIMULATED_V2_MIGRATION_CRASH");
          },
        },
      ];

      expect(() =>
        applySchemaMigrations(driver, { targetVersion: 2, migrations: failingMigrations }),
      ).toThrow("SIMULATED_V2_MIGRATION_CRASH");

      // Guaranteed cleanup: foreign_keys MUST be back ON and DB remains cleanly at v1.
      expect(Number(driver.pragma("foreign_keys", { simple: true }))).toBe(1);
      expect(getSchemaVersion(driver)).toBe(1);
      expect(
        driver
          .prepare<{ name: string }>(
            `SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'temp_partial_should_rollback'`,
          )
          .get(),
      ).toBeUndefined();

      // Retry real v2 migration succeeds cleanly and preserves row.
      const upgraded = applySchemaMigrations(driver);
      expect(upgraded).toBe(2);
      expect(Number(driver.pragma("foreign_keys", { simple: true }))).toBe(1);
      expect(driver.pragma<unknown[]>("foreign_key_check")).toEqual([]);
      const row = driver.prepare<{ op_id: string }>(`SELECT op_id FROM operations WHERE op_id = 'keep-me'`).get();
      expect(row?.op_id).toBe("keep-me");
    } finally {
      driver.close();
    }
  });

  it("rolls back v1 -> v2 migration atomically when a dangling foreign-key record exists, keeping schema v1 intact and restoring foreign_keys=ON (DR-05)", () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "dangling-fk-v1.sqlite");

    const driver = new BetterSqlite3Driver({ filepath: dbPath });
    try {
      expect(applySchemaMigrations(driver, { targetVersion: 1 })).toBe(1);

      // Insert a valid v1 operation row that must remain intact after failed migration.
      driver
        .prepare(`
          INSERT INTO operations (
            op_id, account, product, tool, summary, state,
            fencing_token, version, created_at, updated_at
          ) VALUES ('valid-v1-op', 'acme', 'ads', 'ads_mutate', 'must survive fk rollback', 'APPLIED', 1, 1, '2026-12-20T00:00:00.000Z', '2026-12-20T00:00:00.000Z')
        `)
        .run();

      // Deliberately inject a dangling foreign-key record in child table operation_events
      // (simulating a pre-existing corrupt v1 database).
      driver.pragma("foreign_keys = OFF");
      try {
        driver
          .prepare(`
            INSERT INTO operation_events (
              op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at
            ) VALUES ('non-existent-parent-op', 1, NULL, 'INTENT_RECORDED', 'DANGLING_TEST', NULL, '2026-12-20T00:01:00.000Z')
          `)
          .run();
      } finally {
        driver.pragma("foreign_keys = ON");
      }

      // Attempt v1 -> v2 migration: PRAGMA foreign_key_check MUST fail INSIDE the transaction and roll back atomically.
      expect(() => applySchemaMigrations(driver)).toThrowError(
        expect.objectContaining({ code: "INTEGRITY_FAILED" }),
      );

      // Schema MUST remain at v1 (not committed as v2), foreign_keys MUST be restored ON.
      expect(getSchemaVersion(driver)).toBe(1);
      expect(Number(driver.pragma("foreign_keys", { simple: true }))).toBe(1);

      // No partially committed v2 tables or triggers remain.
      expect(
        driver
          .prepare<{ name: string }>(
            `SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('operation_steps', 'operations_v2')`,
          )
          .all(),
      ).toEqual([]);

      // Original v1 row remains completely intact.
      const intactOp = driver
        .prepare<{ op_id: string; summary: string }>(
          `SELECT op_id, summary FROM operations WHERE op_id = 'valid-v1-op'`,
        )
        .get();
      expect(intactOp).toEqual({ op_id: "valid-v1-op", summary: "must survive fk rollback" });
    } finally {
      driver.close();
    }

    // Reopening via SqlitePersistenceStore must still detect the violation and fail closed (not skip migration).
    expect(() => new SqlitePersistenceStore({ alias: "acme", dbPath })).toThrowError(
      expect.objectContaining({ code: "INTEGRITY_FAILED" }),
    );
  });

  it("enforces PARTIAL_APPLIED terminal immutability and forbids PARTIAL_STEP -> NOT_APPLIED", () => {
    expect(TERMINAL_OPERATION_STATES).toContain("PARTIAL_APPLIED");
    expect(ALLOWED_STATE_TRANSITIONS.PARTIAL_STEP).not.toContain("NOT_APPLIED");
    expect(ALLOWED_STATE_TRANSITIONS.PARTIAL_STEP).toContain("PARTIAL_APPLIED");

    const dir = makeTempDir();
    const dbPath = join(dir, "partial-applied.sqlite");
    const store = new SqlitePersistenceStore({ alias: "acme", dbPath });

    try {
      const intent = store.beginOperationIntent({
        product: "gtm",
        tool: "gtm_publish",
        summary: "Publish container",
        steps: [
          { stepIndex: 1, stepName: "create_version" },
          { stepIndex: 2, stepName: "publish_version" },
        ],
      });

      const claim1 = store.claimStepAttempt({
        opId: intent.operation.opId,
        stepIndex: 1,
        fencingToken: intent.fencing.token,
        expectedOperationVersion: intent.operation.version,
      });
      const step1Done = store.completeStepAttempt({
        opId: intent.operation.opId,
        stepIndex: 1,
        fencingToken: intent.fencing.token,
        expectedOperationVersion: claim1.operation.version,
        expectedStepVersion: claim1.step.version,
        stepOutcome: "APPLIED",
        artifact: { versionId: "12" },
        isFinalStep: false,
      });
      expect(step1Done.operation.state).toBe("PARTIAL_STEP");

      // Direct transition PARTIAL_STEP -> NOT_APPLIED must be rejected.
      expect(() =>
        store.transitionOperation({
          opId: intent.operation.opId,
          fencingToken: intent.fencing.token,
          expectedVersion: step1Done.operation.version,
          toState: "NOT_APPLIED",
        }),
      ).toThrowError(expect.objectContaining({ code: "INVALID_STATE_TRANSITION" }));

      // Step 2 definitive rejection transitions op to terminal PARTIAL_APPLIED.
      const claim2 = store.claimStepAttempt({
        opId: intent.operation.opId,
        stepIndex: 2,
        fencingToken: intent.fencing.token,
        expectedOperationVersion: step1Done.operation.version,
      });
      const step2Failed = store.completeStepAttempt({
        opId: intent.operation.opId,
        stepIndex: 2,
        fencingToken: intent.fencing.token,
        expectedOperationVersion: claim2.operation.version,
        expectedStepVersion: claim2.step.version,
        stepOutcome: "NOT_APPLIED",
        error: new Error("HTTP 403 publish permission denied"),
        isFinalStep: true,
      });
      expect(step2Failed.operation.state).toBe("PARTIAL_APPLIED");

      // Both store API and raw SQL trigger reject mutating PARTIAL_APPLIED.
      expect(() =>
        store.transitionOperation({
          opId: intent.operation.opId,
          fencingToken: intent.fencing.token,
          expectedVersion: step2Failed.operation.version,
          toState: "APPLIED",
        }),
      ).toThrowError(expect.objectContaining({ code: "TERMINAL_IMMUTABLE" }));

      expect(() =>
        store.driver
          .prepare(`UPDATE operations SET state = 'APPLIED' WHERE op_id = ?`)
          .run(intent.operation.opId),
      ).toThrowError(expect.objectContaining({ code: "TERMINAL_IMMUTABLE" }));
    } finally {
      store.close();
    }
  });

  it("enforces per-step single-attempt invariant at DB level and across independent connections", () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "step-claim.sqlite");
    const store1 = new SqlitePersistenceStore({ alias: "acme", dbPath });
    const store2 = new SqlitePersistenceStore({ alias: "acme", dbPath });

    try {
      const intent = store1.beginOperationIntent({
        product: "ads",
        tool: "ads_demand_gen_audience",
        summary: "Build audience",
        steps: [
          { stepIndex: 1, stepName: "create_custom_audience" },
          { stepIndex: 2, stepName: "attach_audience" },
        ],
      });
      expect(intent.steps).toHaveLength(2);
      expect(intent.steps.every((s) => s.attemptCount === 0 && s.stepState === "PENDING")).toBe(true);

      // Step 2 cannot be claimed before Step 1 is APPLIED.
      expect(() =>
        store1.claimStepAttempt({
          opId: intent.operation.opId,
          stepIndex: 2,
          fencingToken: intent.fencing.token,
          expectedOperationVersion: intent.operation.version,
        }),
      ).toThrowError(expect.objectContaining({ code: "INVALID_STATE_TRANSITION" }));

      // First claim succeeds (0 -> 1).
      const claimed = store1.claimStepAttempt({
        opId: intent.operation.opId,
        stepIndex: 1,
        fencingToken: intent.fencing.token,
        expectedOperationVersion: intent.operation.version,
      });
      expect(claimed.step.attemptCount).toBe(1);
      expect(claimed.step.stepState).toBe("IN_FLIGHT");

      // Second claim from an independent connection with stale version fails.
      expect(() =>
        store2.claimStepAttempt({
          opId: intent.operation.opId,
          stepIndex: 1,
          fencingToken: intent.fencing.token,
          expectedOperationVersion: intent.operation.version,
        }),
      ).toThrowError(expect.objectContaining({ code: "CAS_CONFLICT" }));

      // Even with updated version, step cannot be claimed again.
      expect(() =>
        store2.claimStepAttempt({
          opId: intent.operation.opId,
          stepIndex: 1,
          fencingToken: intent.fencing.token,
          expectedOperationVersion: claimed.operation.version,
        }),
      ).toThrowError(PersistenceError);

      // Database CHECK constraint forbids attempt_count = 2.
      expect(() =>
        store1.driver
          .prepare(`UPDATE operation_steps SET attempt_count = 2 WHERE op_id = ? AND step_index = 1`)
          .run(intent.operation.opId),
      ).toThrow();

      // Database trigger forbids resetting attempt_count back to 0 or step_state back to PENDING.
      expect(() =>
        store1.driver
          .prepare(`UPDATE operation_steps SET attempt_count = 0, step_state = 'PENDING' WHERE op_id = ? AND step_index = 1`)
          .run(intent.operation.opId),
      ).toThrow(/STEP_ALREADY_ATTEMPTED/);

      // Database trigger forbids deleting steps.
      expect(() =>
        store1.driver
          .prepare(`DELETE FROM operation_steps WHERE op_id = ?`)
          .run(intent.operation.opId),
      ).toThrow(/OPERATION_STEPS_DELETE_FORBIDDEN/);

      // Crash recovery marks IN_FLIGHT -> OUTCOME_UNKNOWN without resetting attempt_count.
      const inspectionBefore = store2.inspectRecoveryState();
      expect(inspectionBefore.stepsByOpId[intent.operation.opId]?.[0].stepState).toBe("IN_FLIGHT");

      const recovered = store2.markCrashedInFlightAsUnknown({
        opId: intent.operation.opId,
        fencingToken: intent.fencing.token,
        expectedOperationVersion: claimed.operation.version,
        reason: "worker died mid-call",
      });
      expect(recovered.operation.state).toBe("OUTCOME_UNKNOWN");
      expect(recovered.steps[0].stepState).toBe("OUTCOME_UNKNOWN");
      expect(recovered.steps[0].attemptCount).toBe(1);

      // Recovered step can never be moved back to PENDING or re-claimed.
      expect(() =>
        store1.driver
          .prepare(`UPDATE operation_steps SET step_state = 'PENDING' WHERE op_id = ? AND step_index = 1`)
          .run(intent.operation.opId),
      ).toThrow(/STEP_ALREADY_ATTEMPTED/);
    } finally {
      store2.close({ checkpointOnClose: false });
      store1.close();
    }
  });

  it("allows at most one OS child process to win SqlitePersistenceStore.claimStepAttempt() under 3-way concurrency", async () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "multiproc-claim.sqlite");
    const store = new SqlitePersistenceStore({ alias: "acme", dbPath });
    const intent = store.beginOperationIntent({
      product: "ads",
      tool: "ads_mutate",
      summary: "Multi-process single claim race via public store API",
    });
    const opId = intent.operation.opId;
    const fencingToken = intent.fencing.token;
    const expectedVersion = intent.operation.version;
    store.close();

    // Invokes the actual SqlitePersistenceStore.claimStepAttempt() public API in 3 OS child processes.
    const workerScript = `
      import { SqlitePersistenceStore } from ${JSON.stringify(STORE_MODULE_URL)};
      const [dbPath, opId, tokenRaw, verRaw] = process.argv.slice(1);
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath, busyTimeoutMs: 5000 });
      let claimed = false;
      let errorCode = null;
      try {
        store.claimStepAttempt({
          opId,
          stepIndex: 1,
          fencingToken: Number(tokenRaw),
          expectedOperationVersion: Number(verRaw),
        });
        claimed = true;
      } catch (err) {
        errorCode = err && typeof err === "object" && "code" in err ? String(err.code) : String(err);
      } finally {
        store.close({ checkpointOnClose: false });
      }
      process.stdout.write(JSON.stringify({ claimed, errorCode }) + "\\n");
    `;

    const children = [0, 1, 2].map(() =>
      execFileAsync(
        process.execPath,
        ["--import", "tsx", "-e", workerScript, dbPath, opId, String(fencingToken), String(expectedVersion)],
        { cwd: MCP_PACKAGE_DIR },
      ),
    );
    const results = await Promise.all(children);
    const parsed = results.map(
      (r) => JSON.parse(r.stdout.trim()) as { claimed: boolean; errorCode: string | null },
    );
    const winners = parsed.filter((p) => p.claimed);
    const losers = parsed.filter((p) => !p.claimed);
    expect(winners).toHaveLength(1);
    expect(losers).toHaveLength(2);
    for (const loser of losers) {
      expect(["CAS_CONFLICT", "INVALID_STATE_TRANSITION", "STEP_ALREADY_ATTEMPTED"]).toContain(
        loser.errorCode,
      );
    }

    const verifyStore = new SqlitePersistenceStore({ alias: "acme", dbPath });
    try {
      const op = verifyStore.getOperation(opId)!;
      const steps = verifyStore.listOperationSteps(opId);
      const events = verifyStore.listOperationEvents(opId);
      expect(op.state).toBe("IN_FLIGHT");
      expect(op.version).toBe(2);
      expect(steps[0].attemptCount).toBe(1);
      expect(steps[0].stepState).toBe("IN_FLIGHT");
      expect(events.filter((e) => e.eventType === "STEP_CLAIMED")).toHaveLength(1);
      expect(String(verifyStore.driver.pragma("integrity_check", { simple: true }))).toBe("ok");
    } finally {
      verifyStore.close();
    }
  }, 30_000);

  it("enforces account-scoped UNIQUE(account, idempotency_key) across two accounts and across two OS processes on the same account", async () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "account-scoped-idem.sqlite");
    const storeAcme = new SqlitePersistenceStore({ alias: "acme", dbPath });
    const storeBeta = new SqlitePersistenceStore({ alias: "beta", dbPath });

    try {
      // 1 & 2. acme and beta independently create idem-1 in the same DB.
      const opAcme = storeAcme.beginOperationIntent({
        product: "ads",
        tool: "ads_mutate",
        summary: "acme idem-1",
        idempotencyKey: "idem-1",
      });
      const opBeta = storeBeta.beginOperationIntent({
        product: "ads",
        tool: "ads_mutate",
        summary: "beta idem-1",
        idempotencyKey: "idem-1",
      });
      expect(opAcme.operation.opId).not.toBe(opBeta.operation.opId);
      expect(storeAcme.getOperationByIdempotencyKey("idem-1")?.opId).toBe(opAcme.operation.opId);
      expect(storeBeta.getOperationByIdempotencyKey("idem-1")?.opId).toBe(opBeta.operation.opId);

      // 3 & 4. Same account cannot insert duplicate idem-1; multiple NULL keys remain allowed.
      expect(() =>
        storeAcme.beginOperationIntent({
          product: "ads",
          tool: "ads_mutate",
          summary: "acme duplicate idem-1",
          idempotencyKey: "idem-1",
        }),
      ).toThrowError(expect.objectContaining({ code: "DUPLICATE_OPERATION" }));

      const null1 = storeAcme.beginOperationIntent({ product: "ads", tool: "ads_mutate", summary: "null 1" });
      const null2 = storeAcme.beginOperationIntent({ product: "ads", tool: "ads_mutate", summary: "null 2" });
      expect(null1.operation.opId).not.toBe(null2.operation.opId);
    } finally {
      storeBeta.close({ checkpointOnClose: false });
      storeAcme.close();
    }

    // 5. Two independent OS processes on the same account racing on the same idempotencyKey create only 1 operation.
    const idemRaceScript = `
      import { SqlitePersistenceStore } from ${JSON.stringify(STORE_MODULE_URL)};
      import { executeControlledOperation } from ${JSON.stringify(ORCHESTRATOR_MODULE_URL)};
      const [dbPath, key] = process.argv.slice(1);
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath, busyTimeoutMs: 5000 });
      let executed = 0;
      try {
        const res = await executeControlledOperation(store, {
          product: "ads",
          tool: "ads_mutate",
          summary: "OS process race on idempotencyKey",
          idempotencyKey: key,
          steps: [
            {
              stepIndex: 1,
              stepName: "mutate",
              executeOnce: async () => {
                executed++;
                await new Promise((r) => setTimeout(r, 40));
                return { status: "APPLIED", artifact: { ok: true } };
              },
            },
          ],
        });
        process.stdout.write(JSON.stringify({ opId: res.opId, duplicate: res.duplicate, executed }) + "\\n");
      } finally {
        store.close({ checkpointOnClose: false });
      }
    `;

    const raceChildren = [0, 1].map(() =>
      execFileAsync(
        process.execPath,
        ["--import", "tsx", "-e", idemRaceScript, dbPath, "idem-os-race-001"],
        { cwd: MCP_PACKAGE_DIR },
      ),
    );
    const raceOut = (await Promise.all(raceChildren)).map(
      (r) => JSON.parse(r.stdout.trim()) as { opId: string; duplicate: boolean; executed: number },
    );
    expect(raceOut[0].opId).toBe(raceOut[1].opId);
    expect(raceOut.map((r) => r.duplicate).sort()).toEqual([false, true]);
    expect(raceOut.reduce((sum, r) => sum + r.executed, 0)).toBe(1);
  }, 30_000);

  it("enforces isFinalStep consistency, cross-account idempotency isolation, secret-key rejection, and SQLITE_BUSY on step claim", () => {
    const dir = makeTempDir();
    const dbPath = join(dir, "hardening-v2.sqlite");
    const storeA = new SqlitePersistenceStore({ alias: "acme", dbPath, busyTimeoutMs: 5000 });
    const storeB = new SqlitePersistenceStore({ alias: "beta", dbPath, busyTimeoutMs: 0 });

    try {
      const intent = storeA.beginOperationIntent({
        product: "gtm",
        tool: "gtm_publish",
        summary: "Two-step publish",
        idempotencyKey: "idem-scoped-001",
        steps: [
          { stepIndex: 1, stepName: "create_version" },
          { stepIndex: 2, stepName: "publish_version" },
        ],
      });

      // Cross-account idempotency lookup must not leak account A's operation to account B.
      expect(storeA.getOperationByIdempotencyKey("idem-scoped-001")?.opId).toBe(intent.operation.opId);
      expect(storeB.getOperationByIdempotencyKey("idem-scoped-001")).toBeUndefined();

      // Secret-bearing idempotencyKey must fail closed before DB query.
      expect(() =>
        storeA.getOperationByIdempotencyKey("ya29.a0AfH6SM_SECRET_IDEM_LOOKUP_999"),
      ).toThrowError(expect.objectContaining({ code: "REDACTION_FAILED" }));

      // SQLITE_BUSY on claimStepAttempt when another connection holds BEGIN IMMEDIATE.
      const storeA0 = new SqlitePersistenceStore({ alias: "acme", dbPath, busyTimeoutMs: 0 });
      try {
        storeB.driver.exec("BEGIN IMMEDIATE");
        try {
          expect(() =>
            storeA0.claimStepAttempt({
              opId: intent.operation.opId,
              stepIndex: 1,
              fencingToken: intent.fencing.token,
              expectedOperationVersion: intent.operation.version,
            }),
          ).toThrowError(expect.objectContaining({ code: "SQLITE_BUSY" }));
        } finally {
          storeB.driver.exec("ROLLBACK");
        }
        // Step 1 must remain attemptCount=0 after busy failure.
        expect(storeA.listOperationSteps(intent.operation.opId)[0].attemptCount).toBe(0);
      } finally {
        storeA0.close({ checkpointOnClose: false });
      }

      // Claim & complete Step 1 cleanly, then claim Step 2 and pass mismatched isFinalStep=false.
      const c1 = storeA.claimStepAttempt({
        opId: intent.operation.opId,
        stepIndex: 1,
        fencingToken: intent.fencing.token,
        expectedOperationVersion: intent.operation.version,
      });
      const d1 = storeA.completeStepAttempt({
        opId: intent.operation.opId,
        stepIndex: 1,
        fencingToken: intent.fencing.token,
        expectedOperationVersion: c1.operation.version,
        expectedStepVersion: c1.step.version,
        stepOutcome: "APPLIED",
        isFinalStep: false,
      });
      const c2 = storeA.claimStepAttempt({
        opId: intent.operation.opId,
        stepIndex: 2,
        fencingToken: intent.fencing.token,
        expectedOperationVersion: d1.operation.version,
      });

      expect(() =>
        storeA.completeStepAttempt({
          opId: intent.operation.opId,
          stepIndex: 2,
          fencingToken: intent.fencing.token,
          expectedOperationVersion: c2.operation.version,
          expectedStepVersion: c2.step.version,
          stepOutcome: "APPLIED",
          isFinalStep: false, // Mismatch: step 2 is the last step!
        }),
      ).toThrowError(expect.objectContaining({ code: "INVALID_STATE_TRANSITION" }));
    } finally {
      storeB.close({ checkpointOnClose: false });
      storeA.close();
    }
  });
});
