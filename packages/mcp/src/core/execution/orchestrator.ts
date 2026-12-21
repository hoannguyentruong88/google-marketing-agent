// Independent controlled execution orchestrator (P3.2.2.1).
// Enforces: short SQLite transactions only (never open during provider execution),
// idempotency detection before any step runs, atomic per-step attempt claiming (attempt_count <= 1),
// durable artifact persistence between composite steps, CAS/fencing checks,
// honest local-persistence-failure reporting, and safe crash recovery.

import {
  PersistenceError,
  type OperationRecord,
  type OperationStepRecord,
  type PersistedErrorRecord,
} from "../persistence/types.js";
import { sanitizeOpaqueTraceId, type SqlitePersistenceStore } from "../persistence/sqlite-store.js";
import { redactError, redactValue } from "../redaction.js";
import { classifyProviderError } from "./error-classifier.js";
import type {
  ControlledExecutionInput,
  ControlledExecutionOutcome,
  ExecutionStepDefinition,
  RecoverPendingOptions,
  RecoverPendingResult,
  SingleAttemptStepResult,
} from "./types.js";

function collectStepArtifacts(steps: readonly OperationStepRecord[]): Record<number, unknown> {
  const artifacts: Record<number, unknown> = {};
  for (const s of steps) {
    if (s.artifact !== null && s.artifact !== undefined) {
      artifacts[s.stepIndex] = s.artifact;
    }
  }
  return artifacts;
}

function validateStepDefinitions(steps: readonly ExecutionStepDefinition[]): ExecutionStepDefinition[] {
  if (!Array.isArray(steps) || steps.length === 0) {
    throw new PersistenceError(
      "INVALID_STATE_TRANSITION",
      "Controlled execution requires at least one step definition",
    );
  }
  const sorted = [...steps].sort((a, b) => a.stepIndex - b.stepIndex);
  for (let i = 0; i < sorted.length; i++) {
    const expected = i + 1;
    const step = sorted[i];
    if (!Number.isInteger(step.stepIndex) || step.stepIndex !== expected) {
      throw new PersistenceError(
        "INVALID_STATE_TRANSITION",
        `Execution steps must be contiguous starting at 1 (expected ${expected}, got ${String(step.stepIndex)})`,
      );
    }
    if (typeof step.stepName !== "string" || !step.stepName.trim()) {
      throw new PersistenceError(
        "INVALID_STATE_TRANSITION",
        `Execution step ${step.stepIndex} must have a non-empty stepName`,
      );
    }
    if (typeof step.executeOnce !== "function") {
      throw new PersistenceError(
        "INVALID_STATE_TRANSITION",
        `Execution step ${step.stepIndex} must provide an executeOnce function`,
      );
    }
  }
  return sorted;
}

function buildDuplicateOutcome(
  store: SqlitePersistenceStore,
  existing: OperationRecord,
): ControlledExecutionOutcome {
  const steps = store.listOperationSteps(existing.opId);
  return {
    opId: existing.opId,
    state: existing.state,
    duplicate: true,
    fencingToken: existing.fencingToken,
    localPersistenceFailed: false,
    providerRequestId: existing.providerRequestId,
    steps,
    artifacts: collectStepArtifacts(steps),
    error: existing.error,
  };
}

function sanitizeArtifactBestEffort(artifact: unknown): unknown {
  try {
    return redactValue(artifact, {
      boundary: "changelog",
      preserveByteSizeMarkers: true,
      preserveSecretRefs: true,
    }).value;
  } catch {
    return "[REDACTED:SANITIZATION_ERROR]";
  }
}

/**
 * Single-read snapshot of a callback's SingleAttemptStepResult to prevent TOCTOU getters
 * and ensure invalid shapes fail safe to OUTCOME_UNKNOWN.
 */
function snapshotStepResult(
  product: ControlledExecutionInput["product"],
  raw: unknown,
): SingleAttemptStepResult {
  if (!raw || typeof raw !== "object") {
    return {
      status: "OUTCOME_UNKNOWN",
      error: classifyProviderError(product, new Error("Step execution returned an invalid outcome shape")),
    };
  }
  try {
    const obj = raw as Record<string, unknown>;
    const status = obj.status;
    if (status !== "APPLIED" && status !== "NOT_APPLIED" && status !== "OUTCOME_UNKNOWN") {
      return {
        status: "OUTCOME_UNKNOWN",
        error: classifyProviderError(product, new Error("Step execution returned an invalid outcome shape")),
      };
    }
    const rawProviderRequestId = obj.providerRequestId;
    const providerRequestId =
      typeof rawProviderRequestId === "string" ? rawProviderRequestId : undefined;
    const artifact = obj.artifact;
    const resultPayload = obj.resultPayload;
    const error = obj.error;
    return { status, providerRequestId, artifact, resultPayload, error };
  } catch (thrown) {
    return {
      status: "OUTCOME_UNKNOWN",
      error: classifyProviderError(product, thrown),
    };
  }
}

/**
 * Executes a single-step or multi-step composite operation under strict P3.2.2.1 persistence guarantees.
 * Never opens or holds a SQLite transaction while executing `step.executeOnce()`.
 */
export async function executeControlledOperation(
  store: SqlitePersistenceStore,
  input: ControlledExecutionInput,
): Promise<ControlledExecutionOutcome> {
  const sortedSteps = validateStepDefinitions(input.steps);

  // 1. Pre-check duplicate idempotency key before creating intent or running any step.
  if (input.idempotencyKey !== undefined) {
    const trimmedKey = input.idempotencyKey.trim();
    if (trimmedKey) {
      const existing = store.getOperationByIdempotencyKey(trimmedKey);
      if (existing) {
        return buildDuplicateOutcome(store, existing);
      }
    }
  }

  // 2. Persist operation intent, snapshots, and PENDING steps in one short BEGIN IMMEDIATE transaction.
  let intent;
  try {
    intent = store.beginOperationIntent({
      opId: input.opId,
      product: input.product,
      tool: input.tool,
      summary: input.summary,
      idempotencyKey: input.idempotencyKey,
      requestPayload: input.requestPayload,
      snapshots: input.snapshots,
      steps: sortedSteps.map((s) => ({ stepIndex: s.stepIndex, stepName: s.stepName })),
    });
  } catch (err) {
    // Handle concurrent duplicate submission race on UNIQUE(idempotency_key) safely.
    if (
      err instanceof PersistenceError &&
      err.code === "DUPLICATE_OPERATION" &&
      input.idempotencyKey !== undefined
    ) {
      const existing = store.getOperationByIdempotencyKey(input.idempotencyKey.trim());
      if (existing) {
        return buildDuplicateOutcome(store, existing);
      }
    }
    throw err;
  }

  let currentOp = intent.operation;
  let currentSteps = [...intent.steps];
  const fencingToken = intent.fencing.token;
  const priorArtifacts = new Map<number, unknown>();

  // 3. Execute steps sequentially. Each step is claimed atomically before execution,
  //    executed strictly outside SQLite transactions, and persisted durably before the next step begins.
  for (let i = 0; i < sortedSteps.length; i++) {
    const stepDef = sortedSteps[i];
    const isFinalStep = i === sortedSteps.length - 1;

    if (store.driver.inTransaction) {
      throw new PersistenceError(
        "INVALID_STATE_TRANSITION",
        "Refusing to claim step while a SQLite transaction is already open",
      );
    }

    let claimed;
    try {
      claimed = store.claimStepAttempt({
        opId: currentOp.opId,
        stepIndex: stepDef.stepIndex,
        fencingToken,
        expectedOperationVersion: currentOp.version,
      });
    } catch (claimErr) {
      // Before Step 1 runs, no remote mutation has occurred: fail closed by throwing.
      // After Step 1..k-1 have ALREADY APPLIED remotely, report localPersistenceFailed honestly
      // with all durable prior artifacts so the caller never assumes nothing changed.
      if (i === 0) {
        throw claimErr;
      }
      const safeClaimErr = redactError(claimErr, { boundary: "changelog" });
      let latestSteps: OperationStepRecord[] = currentSteps;
      let latestOp: OperationRecord = currentOp;
      try {
        if (store.open) {
          latestOp = store.getOperation(currentOp.opId) ?? currentOp;
          latestSteps = store.listOperationSteps(currentOp.opId);
        }
      } catch {
        // Keep in-memory state if DB is closed/busy.
      }
      return {
        opId: latestOp.opId,
        state: latestOp.state,
        duplicate: false,
        fencingToken,
        localPersistenceFailed: true,
        localPersistenceError: safeClaimErr.message,
        providerRequestId: latestOp.providerRequestId,
        steps: latestSteps,
        artifacts: collectStepArtifacts(latestSteps),
        error: {
          message: safeClaimErr.message,
          redacted: safeClaimErr.redacted,
          failedClosed: safeClaimErr.failedClosed,
          findingCount: safeClaimErr.findings.length,
        },
      };
    }
    currentOp = claimed.operation;
    currentSteps = currentSteps.map((s) =>
      s.stepIndex === claimed.step.stepIndex ? claimed.step : s,
    );

    // Hard invariant: never execute provider code inside an open SQLite transaction.
    if (store.driver.inTransaction) {
      throw new PersistenceError(
        "INVALID_STATE_TRANSITION",
        "SQLite transaction remained open after claimStepAttempt()",
      );
    }

    let stepResult: SingleAttemptStepResult;
    let classifiedFromThrow: ReturnType<typeof classifyProviderError> | undefined;
    try {
      const rawResult = await stepDef.executeOnce({
        opId: currentOp.opId,
        stepIndex: stepDef.stepIndex,
        stepName: stepDef.stepName,
        fencingToken,
        priorArtifacts,
      });
      stepResult = snapshotStepResult(input.product, rawResult);
    } catch (thrown) {
      classifiedFromThrow = classifyProviderError(input.product, thrown);
      stepResult = {
        status: classifiedFromThrow.kind === "PROVEN_NOT_APPLIED" ? "NOT_APPLIED" : "OUTCOME_UNKNOWN",
        providerRequestId: classifiedFromThrow.providerRequestId,
        error: classifiedFromThrow,
      };
    }

    let effectiveStepOutcome: "APPLIED" | "NOT_APPLIED" | "OUTCOME_UNKNOWN" = stepResult.status;
    let errorToPersist: unknown = undefined;
    let providerRequestId = sanitizeOpaqueTraceId(stepResult.providerRequestId);
    // Conservative contradiction guard: APPLIED with a non-null error cannot be trusted as APPLIED.
    if (effectiveStepOutcome === "APPLIED" && stepResult.error !== undefined && stepResult.error !== null) {
      effectiveStepOutcome = "OUTCOME_UNKNOWN";
    }
    if (effectiveStepOutcome !== "APPLIED") {
      if (stepResult.error !== undefined) {
        // Reuse trusted classification only when produced by this catch block;
        // any callback-supplied error object is classified centrally (unbranded plain objects cannot forge PROVEN_NOT_APPLIED).
        const classified =
          classifiedFromThrow ?? classifyProviderError(input.product, stepResult.error);
        errorToPersist = new Error(`[${classified.reasonCode}] ${classified.safeMessage}`);
        providerRequestId = providerRequestId ?? sanitizeOpaqueTraceId(classified.providerRequestId);
        // Fail-safe: never allow a callback claiming NOT_APPLIED with an ambiguous error
        // (e.g. ETIMEDOUT / 5xx / unknown / forged plain object) to seal the operation as NOT_APPLIED.
        if (effectiveStepOutcome === "NOT_APPLIED" && classified.kind !== "PROVEN_NOT_APPLIED") {
          effectiveStepOutcome = "OUTCOME_UNKNOWN";
        }
      } else if (effectiveStepOutcome === "NOT_APPLIED") {
        // Claiming NOT_APPLIED without any error evidence fails safe to OUTCOME_UNKNOWN.
        effectiveStepOutcome = "OUTCOME_UNKNOWN";
        errorToPersist = new Error(
          "[UNVERIFIED_NOT_APPLIED] Step reported NOT_APPLIED without error evidence",
        );
      }
    }

    // Persist step outcome + artifact via CAS. If local persistence fails after a remote call,
    // fail honestly without running subsequent steps or claiming "nothing changed".
    let completed;
    try {
      completed = store.completeStepAttempt({
        opId: currentOp.opId,
        stepIndex: stepDef.stepIndex,
        fencingToken,
        expectedOperationVersion: currentOp.version,
        expectedStepVersion: claimed.step.version,
        stepOutcome: effectiveStepOutcome,
        providerRequestId,
        artifact: stepResult.artifact,
        resultPayload: stepResult.resultPayload,
        error: errorToPersist,
        isFinalStep,
      });
    } catch (persistErr) {
      const safePersistErr = redactError(persistErr, { boundary: "changelog" });
      let latestSteps: OperationStepRecord[] = currentSteps;
      let latestOp: OperationRecord = currentOp;
      try {
        if (store.open) {
          latestOp = store.getOperation(currentOp.opId) ?? currentOp;
          latestSteps = store.listOperationSteps(currentOp.opId);
        }
      } catch {
        // Store itself may be closed or degraded; preserve in-memory state honestly.
      }
      const artifacts = collectStepArtifacts(latestSteps);
      if (stepResult.artifact !== undefined) {
        artifacts[stepDef.stepIndex] = sanitizeArtifactBestEffort(stepResult.artifact);
      }
      const persistedErrRecord: PersistedErrorRecord = {
        message: safePersistErr.message,
        redacted: safePersistErr.redacted,
        failedClosed: safePersistErr.failedClosed,
        findingCount: safePersistErr.findings.length,
      };
      return {
        opId: latestOp.opId,
        state: latestOp.state,
        duplicate: false,
        fencingToken,
        localPersistenceFailed: true,
        localPersistenceError: safePersistErr.message,
        providerRequestId: providerRequestId ?? latestOp.providerRequestId,
        steps: latestSteps,
        artifacts,
        error: persistedErrRecord,
      };
    }

    currentOp = completed.operation;
    currentSteps = [...completed.steps];

    if (completed.step.stepState === "APPLIED") {
      // Only expose Step k's artifact to Step k+1 after it is durably committed in SQLite.
      if (completed.step.artifact !== null && completed.step.artifact !== undefined) {
        priorArtifacts.set(stepDef.stepIndex, completed.step.artifact);
      }
      continue;
    }

    // Step was NOT_APPLIED or OUTCOME_UNKNOWN -> stop immediately; never execute subsequent steps.
    return {
      opId: currentOp.opId,
      state: currentOp.state,
      duplicate: false,
      fencingToken,
      localPersistenceFailed: false,
      providerRequestId: currentOp.providerRequestId,
      steps: currentSteps,
      artifacts: collectStepArtifacts(currentSteps),
      error: currentOp.error,
    };
  }

  return {
    opId: currentOp.opId,
    state: currentOp.state,
    duplicate: false,
    fencingToken,
    localPersistenceFailed: false,
    providerRequestId: currentOp.providerRequestId,
    steps: currentSteps,
    artifacts: collectStepArtifacts(currentSteps),
    error: currentOp.error,
  };
}

/**
 * Recovers crashed IN_FLIGHT operations by transitioning them (and any IN_FLIGHT steps)
 * to OUTCOME_UNKNOWN via CAS. Never re-sends or re-claims any attempted step.
 */
export function recoverPendingOperations(
  store: SqlitePersistenceStore,
  options?: RecoverPendingOptions,
): RecoverPendingResult {
  const reason = options?.reason ?? "Process crashed while mutation step was IN_FLIGHT";
  const inspection = store.inspectRecoveryState();

  const recoveredToUnknown: OperationRecord[] = [];
  const untouchedPending: OperationRecord[] = [];
  const untouchedUnknown: OperationRecord[] = [];
  const errors: Array<{ opId: string; error: string }> = [];

  for (const op of inspection.inFlightOperations) {
    if (op.state === "IN_FLIGHT") {
      try {
        const res = store.markCrashedInFlightAsUnknown({
          opId: op.opId,
          fencingToken: op.fencingToken,
          expectedOperationVersion: op.version,
          reason,
        });
        recoveredToUnknown.push(res.operation);
      } catch (err) {
        const safeErr = redactError(err, { boundary: "changelog" });
        errors.push({ opId: op.opId, error: safeErr.message });
      }
    } else if (op.state === "OUTCOME_UNKNOWN") {
      untouchedUnknown.push(op);
    } else {
      // INTENT_RECORDED or PARTIAL_STEP with no IN_FLIGHT step -> safe, unattempted next step.
      untouchedPending.push(op);
    }
  }

  return {
    recoveredToUnknown,
    untouchedPending,
    untouchedUnknown,
    errors,
  };
}
