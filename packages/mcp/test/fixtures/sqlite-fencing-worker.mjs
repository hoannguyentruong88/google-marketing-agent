// Isolated OS child-process worker for P3.2.1 multi-process WAL fencing-token verification.
// Spawned by packages/mcp/test/sqlite-persistence.test.ts.

import Database from "better-sqlite3";

const [dbPath, account, workerId, iterationsRaw, busyTimeoutRaw] = process.argv.slice(2);
if (!dbPath || !account || !workerId || !iterationsRaw) {
  console.error("Usage: node sqlite-fencing-worker.mjs <dbPath> <account> <workerId> <iterations> [busyTimeoutMs]");
  process.exit(2);
}

const iterations = Number.parseInt(iterationsRaw, 10);
const busyTimeoutMs = busyTimeoutRaw ? Number.parseInt(busyTimeoutRaw, 10) : 5000;
if (!Number.isInteger(iterations) || iterations < 1 || iterations > 10_000) {
  console.error(`Invalid iterations: ${iterationsRaw}`);
  process.exit(2);
}
if (!Number.isInteger(busyTimeoutMs) || busyTimeoutMs < 0) {
  console.error(`Invalid busyTimeoutMs: ${busyTimeoutRaw}`);
  process.exit(2);
}

const db = new Database(dbPath, { timeout: busyTimeoutMs });
db.pragma(`busy_timeout = ${busyTimeoutMs}`);
db.pragma("journal_mode = WAL");
db.pragma("synchronous = FULL");
db.pragma("foreign_keys = ON");

const bumpToken = db.prepare(
  `UPDATE fencing_state
   SET current_token = current_token + 1, updated_at = ?
   WHERE singleton = 1
   RETURNING current_token`,
);
const insertOp = db.prepare(
  `INSERT INTO operations (
     op_id, account, product, tool, summary, state,
     fencing_token, version, idempotency_key,
     request_payload_json, result_payload_json, error_json,
     redacted, created_at, updated_at
   ) VALUES (?, ?, 'ads', 'ads_mutate', ?, 'INTENT_RECORDED', ?, 1, NULL, NULL, NULL, NULL, 0, ?, ?)`,
);
const insertEvent = db.prepare(
  `INSERT INTO operation_events (
     op_id, fencing_token, from_state, to_state, event_type, detail_json, created_at
   ) VALUES (?, ?, NULL, 'INTENT_RECORDED', 'WORKER_INTENT', ?, ?)`,
);

const tokens = [];

try {
  for (let i = 0; i < iterations; i++) {
    db.exec("BEGIN IMMEDIATE");
    try {
      const nowIso = new Date().toISOString();
      const row = bumpToken.get(nowIso);
      const token = row.current_token;
      const opId = `${workerId}-op-${i}-${token}`;
      insertOp.run(opId, account, `worker ${workerId} op ${i}`, token, nowIso, nowIso);
      insertEvent.run(opId, token, JSON.stringify({ workerId, seq: i }), nowIso);
      db.exec("COMMIT");
      tokens.push(token);
    } catch (err) {
      if (db.inTransaction) {
        db.exec("ROLLBACK");
      }
      throw err;
    }
  }

  process.stdout.write(
    JSON.stringify({
      workerId,
      count: tokens.length,
      min: Math.min(...tokens),
      max: Math.max(...tokens),
      tokens,
    }) + "\n",
  );
} finally {
  db.close();
}
