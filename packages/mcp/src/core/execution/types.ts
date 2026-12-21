// Independent execution core contracts (P3.2.2.1).
// Provider-agnostic orchestration types; does not depend on live Ads/GTM/GA4 write transports.

import type {
  OperationProduct,
  OperationRecord,
  OperationState,
  OperationStepRecord,
  PersistedErrorRecord,
  SnapshotInput,
} from "../persistence/types.js";

export type ErrorClassificationKind = "PROVEN_NOT_APPLIED" | "OUTCOME_UNKNOWN";

export interface ClassifiedProviderError {
  readonly kind: ErrorClassificationKind;
  readonly reasonCode: string;
  readonly providerRequestId?: string;
  readonly safeMessage: string;
  readonly redacted: boolean;
  readonly retryableForReadOnly: boolean;
}

export interface StepExecutionContext {
  readonly opId: string;
  readonly stepIndex: number;
  readonly stepName: string;
  readonly fencingToken: number;
  readonly priorArtifacts: ReadonlyMap<number, unknown>;
}

export interface SingleAttemptStepResult<TArtifact = unknown> {
  readonly status: "APPLIED" | "NOT_APPLIED" | "OUTCOME_UNKNOWN";
  readonly providerRequestId?: string;
  readonly artifact?: TArtifact;
  readonly resultPayload?: unknown;
  readonly error?: ClassifiedProviderError | unknown;
}

export interface ExecutionStepDefinition<TArtifact = unknown> {
  readonly stepIndex: number;
  readonly stepName: string;
  readonly executeOnce: (
    ctx: StepExecutionContext,
  ) => Promise<SingleAttemptStepResult<TArtifact>>;
}

export interface ControlledExecutionInput {
  readonly opId?: string;
  readonly product: OperationProduct;
  readonly tool: string;
  readonly summary: string;
  readonly idempotencyKey?: string;
  readonly requestPayload?: unknown;
  readonly snapshots?: readonly SnapshotInput[];
  readonly steps: readonly ExecutionStepDefinition[];
}

export interface ControlledExecutionOutcome {
  readonly opId: string;
  readonly state: OperationState;
  readonly duplicate: boolean;
  readonly fencingToken: number;
  readonly localPersistenceFailed: boolean;
  readonly localPersistenceError?: string;
  readonly providerRequestId: string | null;
  readonly steps: readonly OperationStepRecord[];
  readonly artifacts: Readonly<Record<number, unknown>>;
  readonly error: PersistedErrorRecord | null;
}

export interface RecoverPendingOptions {
  readonly reason?: string;
}

export interface RecoverPendingResult {
  readonly recoveredToUnknown: readonly OperationRecord[];
  readonly untouchedPending: readonly OperationRecord[];
  readonly untouchedUnknown: readonly OperationRecord[];
  readonly errors: readonly { readonly opId: string; readonly error: string }[];
}
