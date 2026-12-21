import { afterEach, describe, expect, it } from "vitest";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SqlitePersistenceStore } from "../src/core/persistence/sqlite-store.js";
import {
  classifyProviderError,
  isClassifiedProviderError,
} from "../src/core/execution/error-classifier.js";
import {
  executeControlledOperation,
  recoverPendingOperations,
} from "../src/core/execution/orchestrator.js";

const tempDirs: string[] = [];

function makeTempDir(prefix = "gma-p3221-exec-"): string {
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

describe("P3.2.2.1 Independent Execution Core", () => {
  describe("Provider error classification (fail-safe OUTCOME_UNKNOWN default)", () => {
    it("classifies Google Ads deterministic rejections vs ambiguous gRPC/transport errors", () => {
      const validationFailure = {
        request_id: "req-ads-valid-001",
        errors: [{ error_code: { campaign_budget_error: "NEGATIVE_MONEY_AMOUNT" }, message: "Invalid budget" }],
      };
      const r1 = classifyProviderError("ads", validationFailure);
      expect(r1.kind).toBe("PROVEN_NOT_APPLIED");
      expect(r1.providerRequestId).toBe("req-ads-valid-001");

      const internalAdsFailure = {
        request_id: "req-ads-int-002",
        errors: [{ error_code: { internal_error: "INTERNAL_ERROR" }, message: "Backend error" }],
      };
      expect(classifyProviderError("ads", internalAdsFailure).kind).toBe("OUTCOME_UNKNOWN");

      expect(classifyProviderError("ads", Object.assign(new Error("bad arg"), { code: 3 })).kind).toBe(
        "PROVEN_NOT_APPLIED",
      );
      expect(classifyProviderError("ads", Object.assign(new Error("unauth"), { code: 16 })).kind).toBe(
        "PROVEN_NOT_APPLIED",
      );

      for (const ambiguousCode of [1, 2, 4, 8, 10, 13, 14, 15]) {
        const res = classifyProviderError(
          "ads",
          Object.assign(new Error(`grpc ${ambiguousCode}`), { code: ambiguousCode }),
        );
        expect(res.kind).toBe("OUTCOME_UNKNOWN");
      }

      expect(
        classifyProviderError("ads", Object.assign(new Error("reset"), { code: "ECONNRESET" })).kind,
      ).toBe("OUTCOME_UNKNOWN");
      expect(classifyProviderError("ads", new Error("boom")).kind).toBe("OUTCOME_UNKNOWN");
    });

    it("classifies GTM and GA4 HTTP 4xx rejections vs 408/429/5xx/abort/unknown errors and redacts secrets", () => {
      const secret = "ya29.a0AfH6SM_CLASSIFIED_ERR_SECRET_001";
      for (const status of [400, 401, 403, 404, 409, 412, 422]) {
        expect(
          classifyProviderError("gtm", { response: { status }, message: `HTTP ${status}` }).kind,
        ).toBe("PROVEN_NOT_APPLIED");
      }
      for (const status of [408, 429, 500, 502, 503, 504]) {
        expect(
          classifyProviderError("ga4", { response: { status }, message: `HTTP ${status}` }).kind,
        ).toBe("OUTCOME_UNKNOWN");
      }

      const abortErr = Object.assign(new Error(`Aborted with ${secret}`), {
        name: "AbortError",
        request_id: secret,
      });
      const out = classifyProviderError("gtm", abortErr);
      expect(out.kind).toBe("OUTCOME_UNKNOWN");
      expect(out.safeMessage).not.toContain(secret);
      expect(out.providerRequestId).toBeUndefined();
      expect(out.redacted).toBe(true);
    });

    it("classifies token acquisition failures as PROVEN_NOT_APPLIED only when pre-dispatch proof (dispatched === false) exists", async () => {
      const secretRefresh = "1//0g_TOKEN_ACQ_SECRET_REFRESH_999999";

      // Proven pre-dispatch token failure -> PROVEN_NOT_APPLIED
      const preDispatchTokenErr = Object.assign(
        new Error(`OAuth token refresh failed for ${secretRefresh}`),
        { dispatched: false, phase: "token_acquisition" },
      );
      const proven = classifyProviderError("ads", preDispatchTokenErr);
      expect(proven.kind).toBe("PROVEN_NOT_APPLIED");
      expect(proven.reasonCode).toBe("PRE_DISPATCH_TOKEN_ACQUISITION_FAILED");
      expect(proven.safeMessage).not.toContain(secretRefresh);
      expect(proven.redacted).toBe(true);

      // Ambiguous token error without dispatched === false -> conservatively OUTCOME_UNKNOWN
      const ambiguousTokenErr = Object.assign(
        new Error(`Token error during call for ${secretRefresh}`),
        { phase: "token_acquisition" },
      );
      const ambiguous = classifyProviderError("ads", ambiguousTokenErr);
      expect(ambiguous.kind).toBe("OUTCOME_UNKNOWN");
      expect(ambiguous.safeMessage).not.toContain(secretRefresh);
      expect(ambiguous.redacted).toBe(true);

      // Verify end-to-end through executeControlledOperation + raw DB scan
      const dir = makeTempDir();
      const dbPath = join(dir, "token-acq.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });
      try {
        const res1 = await executeControlledOperation(store, {
          product: "ads",
          tool: "ads_mutate",
          summary: "Pre-dispatch token failure",
          steps: [
            {
              stepIndex: 1,
              stepName: "mutate",
              executeOnce: async () => {
                throw preDispatchTokenErr;
              },
            },
          ],
        });
        expect(res1.state).toBe("NOT_APPLIED");
        expect(res1.error?.message).not.toContain(secretRefresh);

        const res2 = await executeControlledOperation(store, {
          product: "ads",
          tool: "ads_mutate",
          summary: "Ambiguous token failure",
          steps: [
            {
              stepIndex: 1,
              stepName: "mutate",
              executeOnce: async () => {
                throw ambiguousTokenErr;
              },
            },
          ],
        });
        expect(res2.state).toBe("OUTCOME_UNKNOWN");
        expect(res2.error?.message).not.toContain(secretRefresh);
      } finally {
        store.close();
      }

      const raw = readFileSync(dbPath).toString("latin1");
      expect(raw).not.toContain(secretRefresh);
    });
  });

  describe("Single-step execution, transaction boundaries, and idempotency", () => {
    it("executes provider callback strictly outside SQLite transactions and persists APPLIED outcome", async () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "single-step.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });

      try {
        let calls = 0;
        let inTxDuringCallback = true;

        const outcome = await executeControlledOperation(store, {
          product: "ads",
          tool: "ads_update_budget",
          summary: "Update daily budget to 100 USD",
          idempotencyKey: "idem-budget-001",
          requestPayload: { campaignId: "123", dailyBudget: 100 },
          snapshots: [
            {
              entity: "campaign_budget",
              resourceName: "customers/1/campaignBudgets/9",
              values: { amount_micros: 50_000_000 },
            },
          ],
          steps: [
            {
              stepIndex: 1,
              stepName: "mutate_budget",
              executeOnce: async () => {
                calls++;
                inTxDuringCallback = store.driver.inTransaction;
                return {
                  status: "APPLIED",
                  providerRequestId: "req-ads-9001",
                  artifact: { resourceName: "customers/1/campaignBudgets/9" },
                  resultPayload: { updated: true },
                };
              },
            },
          ],
        });

        expect(calls).toBe(1);
        expect(inTxDuringCallback).toBe(false);
        expect(outcome.state).toBe("APPLIED");
        expect(outcome.duplicate).toBe(false);
        expect(outcome.localPersistenceFailed).toBe(false);
        expect(outcome.providerRequestId).toBe("req-ads-9001");
        expect(outcome.steps[0].attemptCount).toBe(1);
        expect(outcome.steps[0].stepState).toBe("APPLIED");
        expect(outcome.artifacts[1]).toEqual({ resourceName: "customers/1/campaignBudgets/9" });

        // Duplicate idempotencyKey returns existing outcome with ZERO provider calls.
        const dupOutcome = await executeControlledOperation(store, {
          product: "ads",
          tool: "ads_update_budget",
          summary: "Duplicate budget update",
          idempotencyKey: "idem-budget-001",
          steps: [
            {
              stepIndex: 1,
              stepName: "mutate_budget",
              executeOnce: async () => {
                calls++;
                return { status: "APPLIED" };
              },
            },
          ],
        });
        expect(calls).toBe(1);
        expect(dupOutcome.duplicate).toBe(true);
        expect(dupOutcome.opId).toBe(outcome.opId);
        expect(dupOutcome.state).toBe("APPLIED");
      } finally {
        store.close();
      }
    });

    it("handles concurrent duplicate submissions on the same idempotencyKey with exactly one execution", async () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "concurrent-idem.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });

      try {
        let executions = 0;
        const makeInput = () => ({
          product: "gtm" as const,
          tool: "gtm_upsert",
          summary: "Create tag",
          idempotencyKey: "idem-race-001",
          steps: [
            {
              stepIndex: 1,
              stepName: "create_tag",
              executeOnce: async () => {
                executions++;
                await new Promise((r) => setTimeout(r, 25));
                return { status: "APPLIED" as const, artifact: { tagId: "42" } };
              },
            },
          ],
        });

        const [a, b] = await Promise.all([
          executeControlledOperation(store, makeInput()),
          executeControlledOperation(store, makeInput()),
        ]);

        expect(executions).toBe(1);
        expect([a.duplicate, b.duplicate].sort()).toEqual([false, true]);
        expect(a.opId).toBe(b.opId);
      } finally {
        store.close();
      }
    });

    it("maps thrown timeout/5xx/unknown errors to OUTCOME_UNKNOWN with exactly one attempt", async () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "unknown-err.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });

      try {
        let calls = 0;
        const outcome = await executeControlledOperation(store, {
          product: "ads",
          tool: "ads_set_status",
          summary: "Pause campaign",
          steps: [
            {
              stepIndex: 1,
              stepName: "mutate_status",
              executeOnce: async () => {
                calls++;
                throw Object.assign(new Error("Deadline exceeded"), { code: 4 });
              },
            },
          ],
        });

        expect(calls).toBe(1);
        expect(outcome.state).toBe("OUTCOME_UNKNOWN");
        expect(outcome.steps[0].attemptCount).toBe(1);
        expect(outcome.steps[0].stepState).toBe("OUTCOME_UNKNOWN");
        expect(outcome.error?.message).toContain("GRPC_DEADLINE_EXCEEDED");
      } finally {
        store.close();
      }
    });
  });

  describe("Composite multi-step operations, artifact durability, and PARTIAL_APPLIED", () => {
    it("durably commits Step 1 artifact to SQLite before starting Step 2 and completes APPLIED", async () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "composite-ok.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });

      try {
        let step1SeenDurableOnDiskByOtherReader = false;
        let receivedPriorArtifact: unknown = null;

        const outcome = await executeControlledOperation(store, {
          product: "gtm",
          tool: "gtm_publish",
          summary: "Create and publish container version",
          steps: [
            {
              stepIndex: 1,
              stepName: "create_version",
              executeOnce: async () => ({
                status: "APPLIED",
                providerRequestId: "gtm-req-1",
                artifact: { versionId: "17", path: "accounts/1/containers/2/versions/17" },
              }),
            },
            {
              stepIndex: 2,
              stepName: "publish_version",
              executeOnce: async (ctx) => {
                receivedPriorArtifact = ctx.priorArtifacts.get(1);
                // Open an independent connection to prove Step 1 is ALREADY committed in WAL.
                const reader = new SqlitePersistenceStore({ alias: "acme", dbPath });
                try {
                  const op = reader.getOperation(ctx.opId);
                  const steps = reader.listOperationSteps(ctx.opId);
                  step1SeenDurableOnDiskByOtherReader =
                    op?.state === "IN_FLIGHT" &&
                    steps[0]?.stepState === "APPLIED" &&
                    (steps[0]?.artifact as { versionId?: string })?.versionId === "17";
                } finally {
                  reader.close({ checkpointOnClose: false });
                }
                return {
                  status: "APPLIED",
                  providerRequestId: "gtm-req-2",
                  artifact: { liveVersionId: "17" },
                };
              },
            },
          ],
        });

        expect(step1SeenDurableOnDiskByOtherReader).toBe(true);
        expect(receivedPriorArtifact).toEqual({
          versionId: "17",
          path: "accounts/1/containers/2/versions/17",
        });
        expect(outcome.state).toBe("APPLIED");
        expect(outcome.steps.map((s) => [s.stepIndex, s.stepState, s.attemptCount])).toEqual([
          [1, "APPLIED", 1],
          [2, "APPLIED", 1],
        ]);
      } finally {
        store.close();
      }
    });

    it("transitions to terminal PARTIAL_APPLIED when Step 1 succeeds and Step 2 is definitively rejected", async () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "composite-partial.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });

      try {
        let step1Calls = 0;
        let step2Calls = 0;

        const outcome = await executeControlledOperation(store, {
          product: "ads",
          tool: "ads_demand_gen_audience",
          summary: "Create custom audience then attach",
          steps: [
            {
              stepIndex: 1,
              stepName: "create_custom_audience",
              executeOnce: async () => {
                step1Calls++;
                return {
                  status: "APPLIED",
                  artifact: { customAudience: "customers/1/customAudiences/77" },
                };
              },
            },
            {
              stepIndex: 2,
              stepName: "attach_audience",
              executeOnce: async () => {
                step2Calls++;
                throw Object.assign(new Error("Invalid adGroupId"), { code: 3 });
              },
            },
          ],
        });

        expect(step1Calls).toBe(1);
        expect(step2Calls).toBe(1);
        expect(outcome.state).toBe("PARTIAL_APPLIED");
        expect(outcome.artifacts[1]).toEqual({ customAudience: "customers/1/customAudiences/77" });
        expect(outcome.steps.map((s) => [s.stepIndex, s.stepState, s.attemptCount])).toEqual([
          [1, "APPLIED", 1],
          [2, "NOT_APPLIED", 1],
        ]);
      } finally {
        store.close();
      }
    });

    it("never runs Step 2 when Step 1 fails", async () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "composite-step1-fail.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });

      try {
        let step2Calls = 0;
        const outcome = await executeControlledOperation(store, {
          product: "gtm",
          tool: "gtm_publish",
          summary: "Publish fail on step 1",
          steps: [
            {
              stepIndex: 1,
              stepName: "create_version",
              executeOnce: async () => {
                throw { response: { status: 400 }, message: "Compiler error" };
              },
            },
            {
              stepIndex: 2,
              stepName: "publish_version",
              executeOnce: async () => {
                step2Calls++;
                return { status: "APPLIED" };
              },
            },
          ],
        });

        expect(step2Calls).toBe(0);
        expect(outcome.state).toBe("NOT_APPLIED");
        expect(outcome.steps[0].stepState).toBe("NOT_APPLIED");
        expect(outcome.steps[1].stepState).toBe("PENDING");
        expect(outcome.steps[1].attemptCount).toBe(0);
      } finally {
        store.close();
      }
    });
  });

  describe("Local persistence failure reporting, CAS conflict, crash recovery, and secret redaction", () => {
    it("reports localPersistenceFailed honestly without running Step 2 when DB persistence fails after Step 1 succeeds", async () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "persist-fail.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });

      try {
        let step2Calls = 0;
        const outcome = await executeControlledOperation(store, {
          product: "ads",
          tool: "ads_demand_gen_audience",
          summary: "Remote succeeds then DB closes",
          steps: [
            {
              stepIndex: 1,
              stepName: "create_custom_audience",
              executeOnce: async () => {
                // Simulate sudden DB unavailability right after remote call succeeded.
                store.close({ checkpointOnClose: false });
                return {
                  status: "APPLIED",
                  providerRequestId: "req-live-555",
                  artifact: { customAudience: "customers/1/customAudiences/88" },
                };
              },
            },
            {
              stepIndex: 2,
              stepName: "attach_audience",
              executeOnce: async () => {
                step2Calls++;
                return { status: "APPLIED" };
              },
            },
          ],
        });

        expect(step2Calls).toBe(0);
        expect(outcome.localPersistenceFailed).toBe(true);
        expect(outcome.localPersistenceError).toBeTruthy();
        expect(outcome.state).toBe("IN_FLIGHT");
        // IR-03: in-memory steps must accurately reflect IN_FLIGHT / attemptCount=1 after claimStepAttempt committed.
        expect(outcome.steps[0].stepState).toBe("IN_FLIGHT");
        expect(outcome.steps[0].attemptCount).toBe(1);
        expect(outcome.artifacts[1]).toEqual({ customAudience: "customers/1/customAudiences/88" });
      } finally {
        store.close({ checkpointOnClose: false });
      }
    });

    it("recovers crashed IN_FLIGHT operations to OUTCOME_UNKNOWN via recoverPendingOperations without re-sending", async () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "crash-recovery.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });

      try {
        // 1. Crashed before send (INTENT_RECORDED)
        const pendingOp = store.beginOperationIntent({
          product: "ads",
          tool: "ads_mutate",
          summary: "Pending intent",
        });

        // 2. Crashed mid-flight (IN_FLIGHT, step 1 attempt_count = 1)
        const crashedOp = store.beginOperationIntent({
          product: "gtm",
          tool: "gtm_publish",
          summary: "Crashed mid-publish",
          steps: [
            { stepIndex: 1, stepName: "create_version" },
            { stepIndex: 2, stepName: "publish_version" },
          ],
        });
        store.claimStepAttempt({
          opId: crashedOp.operation.opId,
          stepIndex: 1,
          fencingToken: crashedOp.fencing.token,
          expectedOperationVersion: crashedOp.operation.version,
        });

        // 3. Already OUTCOME_UNKNOWN
        const unknownOp = store.beginOperationIntent({
          product: "ga4",
          tool: "ga4_set_key_event",
          summary: "Already unknown",
        });
        const claimedU = store.claimStepAttempt({
          opId: unknownOp.operation.opId,
          stepIndex: 1,
          fencingToken: unknownOp.fencing.token,
          expectedOperationVersion: unknownOp.operation.version,
        });
        store.completeStepAttempt({
          opId: unknownOp.operation.opId,
          stepIndex: 1,
          fencingToken: unknownOp.fencing.token,
          expectedOperationVersion: claimedU.operation.version,
          expectedStepVersion: claimedU.step.version,
          stepOutcome: "OUTCOME_UNKNOWN",
          isFinalStep: true,
        });

        const rec = recoverPendingOperations(store, { reason: "startup crash sweep" });
        expect(rec.errors).toHaveLength(0);
        expect(rec.recoveredToUnknown.map((o) => o.opId)).toEqual([crashedOp.operation.opId]);
        expect(rec.untouchedPending.map((o) => o.opId)).toEqual([pendingOp.operation.opId]);
        expect(rec.untouchedUnknown.map((o) => o.opId)).toEqual([unknownOp.operation.opId]);

        const crashedSteps = store.listOperationSteps(crashedOp.operation.opId);
        expect(crashedSteps[0].stepState).toBe("OUTCOME_UNKNOWN");
        expect(crashedSteps[0].attemptCount).toBe(1);
        expect(crashedSteps[1].stepState).toBe("PENDING");
        expect(crashedSteps[1].attemptCount).toBe(0);
      } finally {
        store.close();
      }
    });

    it("redacts secrets across artifacts, errors, and poisoned providerRequestId before writing SQLite/WAL", async () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "redact-exec.sqlite");
      const token = "ya29.a0AfH6SM_ORCHESTRATOR_SECRET_TOKEN_777";
      const apiKey = "AIzaSyD_ORCHESTRATOR_API_KEY_888999000";
      const secretRef = {
        __secretRef: true as const,
        ref: "vault://ads/exec-webhook",
        kind: "opaque_secret",
      };

      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });
      try {
        const outcome = await executeControlledOperation(store, {
          product: "gtm",
          tool: "gtm_upsert",
          summary: `Update webhook with ${token}`,
          requestPayload: { tokenCount: 55, apiKey, webhookSecret: secretRef },
          steps: [
            {
              stepIndex: 1,
              stepName: "update_tag",
              executeOnce: async () => ({
                status: "APPLIED",
                providerRequestId: token, // Poisoned trace ID must be dropped, never stored!
                artifact: {
                  tagId: "9",
                  keyword: "brand",
                  leakedAuth: `Bearer ${token}`,
                  webhookSecret: secretRef,
                },
              }),
            },
          ],
        });

        expect(outcome.state).toBe("APPLIED");
        expect(outcome.providerRequestId).toBeNull();
        expect((outcome.artifacts[1] as Record<string, unknown>).keyword).toBe("brand");
        expect((outcome.artifacts[1] as Record<string, unknown>).webhookSecret).toEqual(secretRef);
        expect(JSON.stringify(outcome)).not.toContain(token);
        expect(JSON.stringify(outcome)).not.toContain(apiKey);
      } finally {
        store.close();
      }

      const rawDisk = [readFileSync(dbPath)];
      if (existsSync(`${dbPath}-wal`)) rawDisk.push(readFileSync(`${dbPath}-wal`));
      const diskText = Buffer.concat(rawDisk).toString("latin1");
      expect(diskText).not.toContain(token);
      expect(diskText).not.toContain(apiKey);
    });

    it("hardens against prefix-attached trace secrets, TOCTOU ClassifiedProviderError getters, CAS conflicts, SQLITE_BUSY on Step 2, and post-recovery idempotency", async () => {
      const dir = makeTempDir();
      const dbPath = join(dir, "hardening-exec.sqlite");
      const rawToken = "ya29.a0AfH6SM_PREFIX_AND_TOCTOU_SECRET_555";
      const prefixedTrace = `req-${rawToken}`;

      // 1. Prefix-attached secret in providerRequestId and untrusted duck-typed ClassifiedProviderError object (DR-01)
      let reads = 0;
      const toctouErr = {
        kind: "OUTCOME_UNKNOWN",
        get reasonCode() {
          reads++;
          return reads === 1 ? "HTTP_503" : `LEAK_${rawToken}`;
        },
        safeMessage: "Transient error",
        redacted: false,
        retryableForReadOnly: true,
        providerRequestId: prefixedTrace,
      };
      expect(isClassifiedProviderError(toctouErr)).toBe(false);
      const classified = classifyProviderError("gtm", toctouErr);
      expect(isClassifiedProviderError(classified)).toBe(true);
      expect(reads).toBeLessThanOrEqual(1);
      expect(classified.kind).toBe("OUTCOME_UNKNOWN");
      expect(classified.reasonCode).toBe("GTM_UNKNOWN_ERROR");
      expect(classified.providerRequestId).toBeUndefined();
      expect(JSON.stringify(classified)).not.toContain(rawToken);

      const poisonedReasonErr = {
        kind: "OUTCOME_UNKNOWN",
        reasonCode: `ERR_${rawToken}`,
        safeMessage: "Failed",
        redacted: false,
        retryableForReadOnly: true,
      };
      const sanitizedReason = classifyProviderError("gtm", poisonedReasonErr);
      expect(sanitizedReason.kind).toBe("OUTCOME_UNKNOWN");
      expect(sanitizedReason.reasonCode).toBe("GTM_UNKNOWN_ERROR");
      expect(JSON.stringify(sanitizedReason)).not.toContain(rawToken);

      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });
      try {
        // 2. Prefixed secret providerRequestId returned on APPLIED step is dropped cleanly (no localPersistenceFailed)
        const okRes = await executeControlledOperation(store, {
          product: "ads",
          tool: "ads_mutate",
          summary: "Drop unsafe prefixed trace id",
          steps: [
            {
              stepIndex: 1,
              stepName: "mutate",
              executeOnce: async () => ({
                status: "APPLIED",
                providerRequestId: prefixedTrace,
                artifact: { ok: true },
              }),
            },
          ],
        });
        expect(okRes.state).toBe("APPLIED");
        expect(okRes.localPersistenceFailed).toBe(false);
        expect(okRes.providerRequestId).toBeNull();

        // 3. Crash between claim and callback -> restart + recoverPendingOperations -> idempotent duplicate returns OUTCOME_UNKNOWN with 0 calls
        const crashed = store.beginOperationIntent({
          product: "ads",
          tool: "ads_mutate",
          summary: "Crashed right after claim",
          idempotencyKey: "idem-crash-recovery-01",
        });
        store.claimStepAttempt({
          opId: crashed.operation.opId,
          stepIndex: 1,
          fencingToken: crashed.fencing.token,
          expectedOperationVersion: crashed.operation.version,
        });
      } finally {
        store.close();
      }

      const reopened = new SqlitePersistenceStore({ alias: "acme", dbPath });
      try {
        const rec = recoverPendingOperations(reopened);
        expect(rec.recoveredToUnknown).toHaveLength(1);
        expect(rec.recoveredToUnknown[0].state).toBe("OUTCOME_UNKNOWN");

        let resendCalls = 0;
        const dupAfterRecovery = await executeControlledOperation(reopened, {
          product: "ads",
          tool: "ads_mutate",
          summary: "Retry same idempotencyKey after recovery",
          idempotencyKey: "idem-crash-recovery-01",
          steps: [
            {
              stepIndex: 1,
              stepName: "mutate",
              executeOnce: async () => {
                resendCalls++;
                return { status: "APPLIED" };
              },
            },
          ],
        });
        expect(resendCalls).toBe(0);
        expect(dupAfterRecovery.duplicate).toBe(true);
        expect(dupAfterRecovery.state).toBe("OUTCOME_UNKNOWN");

        // 4. CAS conflict mid-step (concurrent worker advances op while Step 1 callback runs)
        let casStep2Calls = 0;
        const casOutcome = await executeControlledOperation(reopened, {
          product: "gtm",
          tool: "gtm_publish",
          summary: "CAS conflict during step 1",
          steps: [
            {
              stepIndex: 1,
              stepName: "create_version",
              executeOnce: async (ctx) => {
                // Another worker marks crashed/abandoned while this callback is in flight.
                const cur = reopened.getOperation(ctx.opId)!;
                reopened.markCrashedInFlightAsUnknown({
                  opId: ctx.opId,
                  fencingToken: ctx.fencingToken,
                  expectedOperationVersion: cur.version,
                  reason: "concurrent recovery took over",
                });
                return { status: "APPLIED", artifact: { versionId: "99" } };
              },
            },
            {
              stepIndex: 2,
              stepName: "publish_version",
              executeOnce: async () => {
                casStep2Calls++;
                return { status: "APPLIED" };
              },
            },
          ],
        });
        expect(casStep2Calls).toBe(0);
        expect(casOutcome.localPersistenceFailed).toBe(true);
        expect(casOutcome.state).toBe("OUTCOME_UNKNOWN");
        expect(casOutcome.artifacts[1]).toEqual({ versionId: "99" });

        // 5. SQLITE_BUSY on Step 2 claim after Step 1 APPLIED returns localPersistenceFailed with Step 1 artifact preserved
        const locker = new SqlitePersistenceStore({ alias: "acme", dbPath, busyTimeoutMs: 5000 });
        const tightStore = new SqlitePersistenceStore({ alias: "acme", dbPath, busyTimeoutMs: 0 });
        try {
          let step1Runs = 0;
          let step2Runs = 0;
          const busyOutcome = await executeControlledOperation(tightStore, {
            product: "ads",
            tool: "ads_demand_gen_audience",
            summary: "Busy lock on step 2 claim",
            steps: [
              {
                stepIndex: 1,
                stepName: "create_custom_audience",
                executeOnce: async () => {
                  step1Runs++;
                  return {
                    status: "APPLIED",
                    artifact: { customAudience: "customers/1/customAudiences/555" },
                  };
                },
              },
              {
                stepIndex: 2,
                stepName: "attach_audience",
                executeOnce: async () => {
                  step2Runs++;
                  return { status: "APPLIED" };
                },
              },
            ],
          });
          expect(busyOutcome.state).toBe("APPLIED");
          expect(step1Runs).toBe(1);
          expect(step2Runs).toBe(1);

          // Now hold a write lock right after Step 1 completes (via custom hook on step 1 -> locking DB before Step 2 claim)
          let step2BusyRuns = 0;
          const origComplete = tightStore.completeStepAttempt.bind(tightStore);
          tightStore.completeStepAttempt = (args) => {
            const res = origComplete(args);
            if (args.stepIndex === 1) {
              locker.driver.exec("BEGIN IMMEDIATE");
            }
            return res;
          };
          let step2LockedOutcome;
          try {
            step2LockedOutcome = await executeControlledOperation(tightStore, {
              product: "ads",
              tool: "ads_demand_gen_audience",
              summary: "Busy lock before step 2 claim",
              steps: [
                {
                  stepIndex: 1,
                  stepName: "create_custom_audience",
                  executeOnce: async () => ({
                    status: "APPLIED",
                    artifact: { customAudience: "customers/1/customAudiences/666" },
                  }),
                },
                {
                  stepIndex: 2,
                  stepName: "attach_audience",
                  executeOnce: async () => {
                    step2BusyRuns++;
                    return { status: "APPLIED" };
                  },
                },
              ],
            });
          } finally {
            if (locker.driver.inTransaction) locker.driver.exec("ROLLBACK");
          }

          expect(step2BusyRuns).toBe(0);
          expect(step2LockedOutcome.localPersistenceFailed).toBe(true);
          expect(step2LockedOutcome.state).toBe("PARTIAL_STEP");
          expect(step2LockedOutcome.artifacts[1]).toEqual({
            customAudience: "customers/1/customAudiences/666",
          });
        } finally {
          tightStore.close({ checkpointOnClose: false });
          locker.close({ checkpointOnClose: false });
        }
      } finally {
        reopened.close();
      }

      // Raw disk scan: zero rawToken anywhere in SQLite or WAL.
      const disk = [readFileSync(dbPath)];
      if (existsSync(`${dbPath}-wal`)) disk.push(readFileSync(`${dbPath}-wal`));
      expect(Buffer.concat(disk).toString("latin1")).not.toContain(rawToken);
    });

    it("enforces IR-01 through IR-04 remediations: account-scoped idempotency, fail-closed NOT_APPLIED downgrade & single-read result getters, composite IR-03 step state, and conservative Ads error classification", async () => {
      // --- IR-04: GoogleAdsFailure 20 vs 21 errors & gRPC ambiguous precedence ---
      const twentyValidationErrors = {
        request_id: "req-20-valid",
        errors: Array.from({ length: 20 }, (_, i) => ({
          error_code: { campaign_budget_error: "NEGATIVE_MONEY_AMOUNT" },
          message: `Invalid budget ${i}`,
        })),
      };
      expect(classifyProviderError("ads", twentyValidationErrors).kind).toBe("PROVEN_NOT_APPLIED");

      const twentyOneWithTailInternal = {
        request_id: "req-21-tail-internal",
        errors: [
          ...twentyValidationErrors.errors,
          { error_code: { internal_error: "INTERNAL_ERROR" }, message: "Backend crash at 21" },
        ],
      };
      const r21 = classifyProviderError("ads", twentyOneWithTailInternal);
      expect(r21.kind).toBe("OUTCOME_UNKNOWN");
      expect(r21.reasonCode).toBe("ADS_FAILURE_TOO_MANY_ERRORS");

      for (const [grpcCode, expectedReason] of [
        [4, "GRPC_DEADLINE_EXCEEDED"],
        [14, "GRPC_UNAVAILABLE"],
        [13, "GRPC_INTERNAL"],
      ] as const) {
        const ambiguousWithErrors = Object.assign(new Error(`gRPC ${grpcCode}`), {
          code: grpcCode,
          errors: [{ error_code: { campaign_budget_error: "NEGATIVE_MONEY_AMOUNT" }, message: "stray" }],
        });
        const res = classifyProviderError("ads", ambiguousWithErrors);
        expect(res.kind).toBe("OUTCOME_UNKNOWN");
        expect(res.reasonCode).toBe(expectedReason);
      }

      const dir = makeTempDir();
      const dbPath = join(dir, "ir01-to-ir04.sqlite");
      const storeAcme = new SqlitePersistenceStore({ alias: "acme", dbPath });
      const storeBeta = new SqlitePersistenceStore({ alias: "beta", dbPath });
      try {
        // --- IR-01: acme and beta use same idempotencyKey "idem-1" independently ---
        let acmeCalls = 0;
        let betaCalls = 0;
        const acme1 = await executeControlledOperation(storeAcme, {
          product: "ads",
          tool: "ads_mutate",
          summary: "acme idem-1",
          idempotencyKey: "idem-1",
          steps: [
            {
              stepIndex: 1,
              stepName: "mutate",
              executeOnce: async () => {
                acmeCalls++;
                return { status: "APPLIED", artifact: { owner: "acme" } };
              },
            },
          ],
        });
        const beta1 = await executeControlledOperation(storeBeta, {
          product: "ads",
          tool: "ads_mutate",
          summary: "beta idem-1",
          idempotencyKey: "idem-1",
          steps: [
            {
              stepIndex: 1,
              stepName: "mutate",
              executeOnce: async () => {
                betaCalls++;
                return { status: "APPLIED", artifact: { owner: "beta" } };
              },
            },
          ],
        });
        expect(acmeCalls).toBe(1);
        expect(betaCalls).toBe(1);
        expect(acme1.duplicate).toBe(false);
        expect(beta1.duplicate).toBe(false);
        expect(acme1.opId).not.toBe(beta1.opId);

        const acme2 = await executeControlledOperation(storeAcme, {
          product: "ads",
          tool: "ads_mutate",
          summary: "acme idem-1 repeat",
          idempotencyKey: "idem-1",
          steps: [{ stepIndex: 1, stepName: "mutate", executeOnce: async () => ({ status: "APPLIED" }) }],
        });
        const beta2 = await executeControlledOperation(storeBeta, {
          product: "ads",
          tool: "ads_mutate",
          summary: "beta idem-1 repeat",
          idempotencyKey: "idem-1",
          steps: [{ stepIndex: 1, stepName: "mutate", executeOnce: async () => ({ status: "APPLIED" }) }],
        });
        expect(acme2.duplicate).toBe(true);
        expect(acme2.opId).toBe(acme1.opId);
        expect(beta2.duplicate).toBe(true);
        expect(beta2.opId).toBe(beta1.opId);

        // --- IR-02: NOT_APPLIED + ambiguous errors MUST downgrade to OUTCOME_UNKNOWN ---
        for (const [label, errObj] of [
          ["ETIMEDOUT", Object.assign(new Error("timed out"), { code: "ETIMEDOUT" })],
          ["ECONNRESET", Object.assign(new Error("reset"), { code: "ECONNRESET" })],
          ["HTTP_503", { response: { status: 503 }, message: "Service Unavailable" }],
        ] as const) {
          const out = await executeControlledOperation(storeAcme, {
            product: "gtm",
            tool: "gtm_upsert",
            summary: `IR-02 fail-closed ${label}`,
            steps: [
              {
                stepIndex: 1,
                stepName: "upsert",
                executeOnce: async () => ({ status: "NOT_APPLIED", error: errObj }),
              },
            ],
          });
          expect(out.state).toBe("OUTCOME_UNKNOWN");
          expect(out.steps[0].stepState).toBe("OUTCOME_UNKNOWN");
        }

        // NOT_APPLIED + explicit proven pre-dispatch error -> stays NOT_APPLIED
        const provenPreDispatch = await executeControlledOperation(storeAcme, {
          product: "ads",
          tool: "ads_mutate",
          summary: "IR-02 proven pre-dispatch",
          steps: [
            {
              stepIndex: 1,
              stepName: "mutate",
              executeOnce: async () => ({
                status: "NOT_APPLIED",
                error: Object.assign(new Error("No token"), {
                  dispatched: false,
                  phase: "token_acquisition",
                }),
              }),
            },
          ],
        });
        expect(provenPreDispatch.state).toBe("NOT_APPLIED");

        // NOT_APPLIED with NO error evidence -> conservatively OUTCOME_UNKNOWN
        const noErrProof = await executeControlledOperation(storeAcme, {
          product: "ads",
          tool: "ads_mutate",
          summary: "IR-02 missing error proof",
          steps: [
            {
              stepIndex: 1,
              stepName: "mutate",
              executeOnce: async () => ({ status: "NOT_APPLIED" }),
            },
          ],
        });
        expect(noErrProof.state).toBe("OUTCOME_UNKNOWN");

        // Contradictory APPLIED + error -> conservatively OUTCOME_UNKNOWN
        const contradictory = await executeControlledOperation(storeAcme, {
          product: "ads",
          tool: "ads_mutate",
          summary: "IR-02 contradictory applied+error",
          steps: [
            {
              stepIndex: 1,
              stepName: "mutate",
              executeOnce: async () => ({
                status: "APPLIED",
                error: new Error("500 ambiguous contradiction"),
              }),
            },
          ],
        });
        expect(contradictory.state).toBe("OUTCOME_UNKNOWN");

        // Getter-based callback result object: each property read AT MOST ONCE (TOCTOU-safe)
        const readCounts = { status: 0, providerRequestId: 0, artifact: 0, resultPayload: 0, error: 0 };
        const getterResult = {
          get status() {
            readCounts.status++;
            return (readCounts.status === 1 ? "APPLIED" : "NOT_APPLIED") as "APPLIED";
          },
          get providerRequestId() {
            readCounts.providerRequestId++;
            return "req-getter-001";
          },
          get artifact() {
            readCounts.artifact++;
            return { id: "a1" };
          },
          get resultPayload() {
            readCounts.resultPayload++;
            return { ok: true };
          },
          get error() {
            readCounts.error++;
            return undefined;
          },
        };
        const getterOut = await executeControlledOperation(storeAcme, {
          product: "ads",
          tool: "ads_mutate",
          summary: "IR-02 single-read getter result",
          steps: [{ stepIndex: 1, stepName: "mutate", executeOnce: async () => getterResult }],
        });
        expect(getterOut.state).toBe("APPLIED");
        expect(readCounts).toEqual({
          status: 1,
          providerRequestId: 1,
          artifact: 1,
          resultPayload: 1,
          error: 1,
        });

        // --- IR-03: Composite operation where Step 2 closes DB before completeStepAttempt ---
        const storeComp = new SqlitePersistenceStore({ alias: "acme", dbPath: join(dir, "ir03-comp.sqlite") });
        try {
          const compOut = await executeControlledOperation(storeComp, {
            product: "gtm",
            tool: "gtm_publish",
            summary: "IR-03 composite DB close during step 2",
            steps: [
              {
                stepIndex: 1,
                stepName: "create_version",
                executeOnce: async () => ({
                  status: "APPLIED",
                  artifact: { versionId: "21" },
                }),
              },
              {
                stepIndex: 2,
                stepName: "publish_version",
                executeOnce: async () => {
                  storeComp.close({ checkpointOnClose: false });
                  return {
                    status: "APPLIED",
                    artifact: { liveVersionId: "21" },
                  };
                },
              },
            ],
          });
          expect(compOut.localPersistenceFailed).toBe(true);
          expect(compOut.steps[0].stepState).toBe("APPLIED");
          expect(compOut.steps[0].attemptCount).toBe(1);
          expect(compOut.steps[1].stepState).toBe("IN_FLIGHT");
          expect(compOut.steps[1].attemptCount).toBe(1);
          expect(compOut.artifacts[1]).toEqual({ versionId: "21" });
          expect(compOut.artifacts[2]).toEqual({ liveVersionId: "21" });
        } finally {
          storeComp.close({ checkpointOnClose: false });
        }
      } finally {
        storeBeta.close({ checkpointOnClose: false });
        storeAcme.close();
      }
    });

    it("enforces DR-01 (rejects forged PROVEN_NOT_APPLIED objects) and DR-02 (fail-closed Google Ads allowlist for protobuf error families and enum values)", async () => {
      // --- DR-02: Fail-closed Google Ads protobuf allowlist (verified against google-ads-node v23) ---
      const dr02UnknownCases: Array<[string, unknown, string]> = [
        [
          "request_error: RPC_DEADLINE_TOO_SHORT (string)",
          { errors: [{ error_code: { request_error: "RPC_DEADLINE_TOO_SHORT" } }] },
          "ADS_FAILURE_UNALLOWED_ENUM_VALUE",
        ],
        [
          "request_error: 33 (numeric RPC_DEADLINE_TOO_SHORT)",
          { errors: [{ error_code: { request_error: 33 } }] },
          "ADS_FAILURE_UNALLOWED_ENUM_VALUE",
        ],
        [
          "requestError: 33 (camelCase numeric RPC_DEADLINE_TOO_SHORT)",
          { errors: [{ errorCode: { requestError: 33 } }] },
          "ADS_FAILURE_UNALLOWED_ENUM_VALUE",
        ],
        [
          "campaign_budget_error: UNKNOWN (string)",
          { errors: [{ error_code: { campaign_budget_error: "UNKNOWN" } }] },
          "ADS_FAILURE_UNALLOWED_ENUM_VALUE",
        ],
        [
          "campaign_budget_error: 1 (numeric UNKNOWN)",
          { errors: [{ error_code: { campaign_budget_error: 1 } }] },
          "ADS_FAILURE_UNALLOWED_ENUM_VALUE",
        ],
        [
          "campaign_budget_error: UNSPECIFIED (string)",
          { errors: [{ error_code: { campaign_budget_error: "UNSPECIFIED" } }] },
          "ADS_FAILURE_UNALLOWED_ENUM_VALUE",
        ],
        [
          "campaign_budget_error: 0 (numeric UNSPECIFIED)",
          { errors: [{ error_code: { campaign_budget_error: 0 } }] },
          "ADS_FAILURE_UNALLOWED_ENUM_VALUE",
        ],
        [
          "camelCase internalError under error_code",
          { errors: [{ error_code: { internalError: "INTERNAL_ERROR" } }] },
          "ADS_INTERNAL_ERROR",
        ],
        [
          "camelCase internalError under errorCode",
          { errors: [{ errorCode: { internalError: 2 } }] },
          "ADS_INTERNAL_ERROR",
        ],
        [
          "camelCase quotaError under error_code",
          { errors: [{ error_code: { quotaError: "RESOURCE_EXHAUSTED" } }] },
          "ADS_QUOTA_ERROR",
        ],
        [
          "camelCase databaseError under errorCode",
          { errors: [{ errorCode: { databaseError: "CONCURRENT_MODIFICATION" } }] },
          "ADS_DATABASE_ERROR",
        ],
        [
          "InternalError.DEADLINE_EXCEEDED",
          { errors: [{ error_code: { internal_error: "DEADLINE_EXCEEDED" } }] },
          "ADS_INTERNAL_ERROR",
        ],
        [
          "DatabaseError.CONCURRENT_MODIFICATION",
          { errors: [{ error_code: { database_error: "CONCURRENT_MODIFICATION" } }] },
          "ADS_DATABASE_ERROR",
        ],
        [
          "unrecognized error-family key (non-v23 budget_error)",
          { errors: [{ error_code: { budget_error: "NEGATIVE_MONEY_AMOUNT" } }] },
          "ADS_FAILURE_UNALLOWED_FAMILY",
        ],
        [
          "unrecognized future error-family key",
          { errors: [{ error_code: { future_transient_error: "RETRY_LATER" } }] },
          "ADS_FAILURE_UNALLOWED_FAMILY",
        ],
        [
          "unrecognized enum value under allowlisted family",
          { errors: [{ error_code: { request_error: "FUTURE_UNKNOWN_ENUM_999" } }] },
          "ADS_FAILURE_UNALLOWED_ENUM_VALUE",
        ],
        [
          "unrecognized numeric enum value under allowlisted family",
          { errors: [{ error_code: { campaign_budget_error: 9999 } }] },
          "ADS_FAILURE_UNALLOWED_ENUM_VALUE",
        ],
        [
          "gRPC INVALID_ARGUMENT (3) paired with RPC_DEADLINE_TOO_SHORT must fail closed",
          Object.assign(new Error("rpc deadline too short"), {
            code: 3,
            errors: [{ error_code: { request_error: "RPC_DEADLINE_TOO_SHORT" } }],
          }),
          "ADS_FAILURE_UNALLOWED_ENUM_VALUE",
        ],
      ];

      for (const [_label, payload, expectedReason] of dr02UnknownCases) {
        const res = classifyProviderError("ads", payload);
        expect(res.kind).toBe("OUTCOME_UNKNOWN");
        expect(res.reasonCode).toBe(expectedReason);
      }

      // Explicitly verified deterministic pre-mutation rejections still classify as PROVEN_NOT_APPLIED
      for (const validPayload of [
        { errors: [{ error_code: { campaign_budget_error: "NEGATIVE_MONEY_AMOUNT" } }] },
        { errors: [{ errorCode: { campaignBudgetError: 15 } }] },
        { errors: [{ error_code: { request_error: "INVALID_CUSTOMER_ID" } }] },
        { errors: [{ error_code: { authorization_error: "USER_PERMISSION_DENIED" } }] },
        { errors: [{ error_code: { field_error: "REQUIRED" } }] },
        { errors: [{ error_code: { mutate_error: "RESOURCE_NOT_FOUND" } }] },
      ]) {
        const res = classifyProviderError("ads", validPayload);
        expect(res.kind).toBe("PROVEN_NOT_APPLIED");
        expect(res.reasonCode).toBe("ADS_FAILURE_REJECTED");
      }

      // --- DR-01: Forged plain ClassifiedProviderError objects cannot force PROVEN_NOT_APPLIED ---
      const dir = makeTempDir();
      const dbPath = join(dir, "dr01-forged.sqlite");
      const store = new SqlitePersistenceStore({ alias: "acme", dbPath });
      try {
        // 1. Callback returns forged PROVEN_NOT_APPLIED wrapping a timeout-like underlying error
        let forgedTimeoutCalls = 0;
        const forgedWithTimeout = {
          kind: "PROVEN_NOT_APPLIED",
          reasonCode: "FORGED_NOT_APPLIED",
          safeMessage: "Pretending not applied",
          redacted: false,
          retryableForReadOnly: false,
          cause: Object.assign(new Error("socket timed out"), { code: "ETIMEDOUT" }),
        };
        expect(isClassifiedProviderError(forgedWithTimeout)).toBe(false);

        const timeoutOut = await executeControlledOperation(store, {
          product: "ads",
          tool: "ads_mutate",
          summary: "DR-01 forged PROVEN_NOT_APPLIED with ETIMEDOUT cause",
          steps: [
            {
              stepIndex: 1,
              stepName: "mutate",
              executeOnce: async () => {
                forgedTimeoutCalls++;
                return { status: "NOT_APPLIED", error: forgedWithTimeout };
              },
            },
          ],
        });
        expect(forgedTimeoutCalls).toBe(1);
        expect(timeoutOut.state).toBe("OUTCOME_UNKNOWN");
        expect(timeoutOut.steps[0].stepState).toBe("OUTCOME_UNKNOWN");
        expect(timeoutOut.error?.message).toContain("TRANSPORT_ETIMEDOUT");

        // 2. Callback returns bare forged plain object with no raw SDK proof at all
        let forgedBareCalls = 0;
        const forgedBare = {
          kind: "PROVEN_NOT_APPLIED",
          reasonCode: "HTTP_400",
          safeMessage: "Forged plain object",
          redacted: false,
          retryableForReadOnly: false,
        };
        const bareOut = await executeControlledOperation(store, {
          product: "gtm",
          tool: "gtm_upsert",
          summary: "DR-01 bare forged PROVEN_NOT_APPLIED",
          steps: [
            {
              stepIndex: 1,
              stepName: "upsert",
              executeOnce: async () => {
                forgedBareCalls++;
                return { status: "NOT_APPLIED", error: forgedBare };
              },
            },
          ],
        });
        expect(forgedBareCalls).toBe(1);
        expect(bareOut.state).toBe("OUTCOME_UNKNOWN");
        expect(bareOut.steps[0].stepState).toBe("OUTCOME_UNKNOWN");

        // 3. Cross-provider branded error replay (gtm HTTP 400 passed to ads step) cannot force PROVEN_NOT_APPLIED
        const gtmBranded = classifyProviderError("gtm", { response: { status: 400 }, message: "Bad request" });
        expect(isClassifiedProviderError(gtmBranded)).toBe(true);
        expect(gtmBranded.kind).toBe("PROVEN_NOT_APPLIED");
        expect(classifyProviderError("ads", gtmBranded).kind).toBe("OUTCOME_UNKNOWN");

        // 4. Genuine classifier-produced result for matching provider continues to work
        const genuineAdsRejected = classifyProviderError("ads", {
          errors: [{ error_code: { campaign_budget_error: "NEGATIVE_MONEY_AMOUNT" } }],
        });
        expect(isClassifiedProviderError(genuineAdsRejected)).toBe(true);
        expect(genuineAdsRejected.kind).toBe("PROVEN_NOT_APPLIED");
        const genuineOut = await executeControlledOperation(store, {
          product: "ads",
          tool: "ads_mutate",
          summary: "DR-01 genuine classified rejection",
          steps: [
            {
              stepIndex: 1,
              stepName: "mutate",
              executeOnce: async () => ({ status: "NOT_APPLIED", error: genuineAdsRejected }),
            },
          ],
        });
        expect(genuineOut.state).toBe("NOT_APPLIED");
        expect(genuineOut.steps[0].stepState).toBe("NOT_APPLIED");
      } finally {
        store.close();
      }
    });

    it("enforces RR-01: Google Ads ErrorCode oneof requires exactly one recognized own enumerable key", () => {
      // 1. Two recognized allowlisted oneof keys simultaneously -> fail-closed OUTCOME_UNKNOWN
      const twoRecognized = classifyProviderError("ads", {
        errors: [
          {
            error_code: {
              campaign_budget_error: "NEGATIVE_MONEY_AMOUNT",
              field_error: "REQUIRED",
            },
          },
        ],
      });
      expect(twoRecognized.kind).toBe("OUTCOME_UNKNOWN");
      expect(twoRecognized.reasonCode).toBe("ADS_FAILURE_MULTIPLE_ERROR_CODES");

      // 2. One recognized key plus one unrecognized key -> fail-closed OUTCOME_UNKNOWN
      const recognizedPlusUnknown = classifyProviderError("ads", {
        errors: [
          {
            error_code: {
              campaign_budget_error: "NEGATIVE_MONEY_AMOUNT",
              future_unknown_error: "SOMETHING",
            },
          },
        ],
      });
      expect(recognizedPlusUnknown.kind).toBe("OUTCOME_UNKNOWN");
      expect(recognizedPlusUnknown.reasonCode).toBe("ADS_FAILURE_MULTIPLE_ERROR_CODES");

      // 3. Empty oneof object (and inherited-only prototype key) -> fail-closed OUTCOME_UNKNOWN
      const emptyOneof = classifyProviderError("ads", {
        errors: [{ error_code: {} }],
      });
      expect(emptyOneof.kind).toBe("OUTCOME_UNKNOWN");
      expect(emptyOneof.reasonCode).toBe("ADS_FAILURE_EMPTY_ERROR_CODE");

      const inheritedOnly = classifyProviderError("ads", {
        errors: [{ error_code: Object.create({ campaign_budget_error: "NEGATIVE_MONEY_AMOUNT" }) }],
      });
      expect(inheritedOnly.kind).toBe("OUTCOME_UNKNOWN");
      expect(inheritedOnly.reasonCode).toBe("ADS_FAILURE_EMPTY_ERROR_CODE");

      // 4. Conflicting error_code and errorCode representations -> fail-closed OUTCOME_UNKNOWN
      const conflictingAlias = classifyProviderError("ads", {
        errors: [
          {
            error_code: { campaign_budget_error: "NEGATIVE_MONEY_AMOUNT" },
            errorCode: { campaignBudgetError: 15 },
          },
        ],
      });
      expect(conflictingAlias.kind).toBe("OUTCOME_UNKNOWN");
      expect(conflictingAlias.reasonCode).toBe("ADS_FAILURE_AMBIGUOUS_ERROR_CODE");

      // 5. Hostile getter & Proxy ownKeys throwing during inspection -> fail-closed OUTCOME_UNKNOWN
      let getterReads = 0;
      const hostileGetterOneof = classifyProviderError("ads", {
        errors: [
          {
            error_code: {
              get campaign_budget_error() {
                getterReads++;
                throw new Error("HOSTILE_ONEOF_GETTER");
              },
            },
          },
        ],
      });
      expect(hostileGetterOneof.kind).toBe("OUTCOME_UNKNOWN");
      expect(hostileGetterOneof.reasonCode).toBe("ADS_FAILURE_UNALLOWED_ENUM_VALUE");
      // Bounded reads: at most once in redactError() and once in classifyGoogleAdsFailureObject().
      expect(getterReads).toBeLessThanOrEqual(2);

      const hostileProxy = new Proxy(
        {},
        {
          ownKeys() {
            throw new Error("HOSTILE_PROXY_OWNKEYS");
          },
        },
      );
      const hostileProxyRes = classifyProviderError("ads", {
        errors: [{ error_code: hostileProxy }],
      });
      expect(hostileProxyRes.kind).toBe("OUTCOME_UNKNOWN");
      expect(hostileProxyRes.reasonCode).toBe("ADS_FAILURE_HOSTILE_ERROR_CODE");

      // 6. Valid object with exactly one recognized key still follows existing classification
      let singleReadCount = 0;
      const validSingleKey = classifyProviderError("ads", {
        errors: [
          {
            error_code: {
              get campaign_budget_error() {
                singleReadCount++;
                return "NEGATIVE_MONEY_AMOUNT";
              },
            },
          },
        ],
      });
      expect(validSingleKey.kind).toBe("PROVEN_NOT_APPLIED");
      expect(validSingleKey.reasonCode).toBe("ADS_FAILURE_REJECTED");
      expect(singleReadCount).toBeLessThanOrEqual(2);
    });
  });
});
