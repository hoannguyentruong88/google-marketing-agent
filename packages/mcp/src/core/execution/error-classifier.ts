// Provider-specific, fail-safe error classification for controlled single-attempt mutations (P3.2.2.1).
// Never assumes an unknown, timeout, 5xx, or transport error means NOT_APPLIED.
// All messages pass through P3.1 redactError(); request IDs are strictly validated against secret patterns.

import type { OperationProduct } from "../persistence/types.js";
import { sanitizeOpaqueTraceId } from "../persistence/sqlite-store.js";
import { redactError } from "../redaction.js";
import type { ClassifiedProviderError } from "./types.js";

// Module-private, non-exported Symbol brand that identifies results genuinely produced
// by classifyProviderError() for a specific provider. Untrusted plain objects cannot forge it.
const TRUSTED_CLASSIFIED_ERROR_BRAND = Symbol("gma.execution.TrustedClassifiedProviderError");

// gRPC status codes that deterministically prove rejection prior to mutation (when partial_failure=false).
const GRPC_PROVEN_NOT_APPLIED_CODES = new Set<number>([
  3, // INVALID_ARGUMENT
  5, // NOT_FOUND
  7, // PERMISSION_DENIED
  9, // FAILED_PRECONDITION
  16, // UNAUTHENTICATED
]);

// gRPC status codes that are ambiguous or transient -> always OUTCOME_UNKNOWN for mutations.
const GRPC_AMBIGUOUS_CODES: Readonly<Record<number, string>> = Object.freeze({
  1: "GRPC_CANCELLED",
  2: "GRPC_UNKNOWN",
  4: "GRPC_DEADLINE_EXCEEDED",
  8: "GRPC_RESOURCE_EXHAUSTED",
  10: "GRPC_ABORTED",
  13: "GRPC_INTERNAL",
  14: "GRPC_UNAVAILABLE",
  15: "GRPC_DATA_LOSS",
});

// Explicitly ambiguous Google Ads protobuf error_code families (both snake_case and camelCase).
const ADS_AMBIGUOUS_FAMILY_REASON: Readonly<Record<string, string>> = Object.freeze({
  internal_error: "ADS_INTERNAL_ERROR",
  internalError: "ADS_INTERNAL_ERROR",
  quota_error: "ADS_QUOTA_ERROR",
  quotaError: "ADS_QUOTA_ERROR",
  database_error: "ADS_DATABASE_ERROR",
  databaseError: "ADS_DATABASE_ERROR",
  partial_failure_error: "ADS_PARTIAL_FAILURE_ERROR",
  partialFailureError: "ADS_PARTIAL_FAILURE_ERROR",
});

// Conservative allowlist of Google Ads v23 protobuf error_code families and verified pre-mutation
// deterministic rejection enum values (verified against google-ads-node/build/protos/protos.d.ts).
// Explicitly excludes UNSPECIFIED (0), UNKNOWN (1), RequestError.RPC_DEADLINE_TOO_SHORT (33),
// and all unrecognized families/values -> fail-closed OUTCOME_UNKNOWN.
const ADS_ALLOWLISTED_REJECT_VALUES: Readonly<Record<string, ReadonlySet<string | number>>> = Object.freeze({
  campaign_budget_error: new Set<string | number>([
    "CAMPAIGN_BUDGET_REMOVED", 2,
    "CAMPAIGN_BUDGET_IN_USE", 3,
    "CAMPAIGN_BUDGET_PERIOD_NOT_AVAILABLE", 4,
    "CANNOT_MODIFY_FIELD_OF_IMPLICITLY_SHARED_CAMPAIGN_BUDGET", 6,
    "CANNOT_UPDATE_CAMPAIGN_BUDGET_TO_IMPLICITLY_SHARED", 7,
    "CANNOT_UPDATE_CAMPAIGN_BUDGET_TO_EXPLICITLY_SHARED_WITHOUT_NAME", 8,
    "CANNOT_UPDATE_CAMPAIGN_BUDGET_TO_EXPLICITLY_SHARED", 9,
    "CANNOT_USE_IMPLICITLY_SHARED_CAMPAIGN_BUDGET_WITH_MULTIPLE_CAMPAIGNS", 10,
    "DUPLICATE_NAME", 11,
    "MONEY_AMOUNT_IN_WRONG_CURRENCY", 12,
    "MONEY_AMOUNT_LESS_THAN_CURRENCY_MINIMUM_CPC", 13,
    "MONEY_AMOUNT_TOO_LARGE", 14,
    "NEGATIVE_MONEY_AMOUNT", 15,
    "NON_MULTIPLE_OF_MINIMUM_CURRENCY_UNIT", 16,
    "CAMPAIGN_BUDGET_CANNOT_BE_SHARED", 17,
    "TOTAL_BUDGET_AMOUNT_MUST_BE_UNSET_FOR_BUDGET_PERIOD_DAILY", 18,
    "INVALID_PERIOD", 19,
    "CANNOT_USE_ACCELERATED_DELIVERY_MODE", 20,
    "BUDGET_AMOUNT_MUST_BE_UNSET_FOR_CUSTOM_BUDGET_PERIOD", 21,
    "BUDGET_BELOW_PER_DAY_MINIMUM", 22,
  ]),
  authentication_error: new Set<string | number>([
    "AUTHENTICATION_ERROR", 2,
    "CLIENT_CUSTOMER_ID_INVALID", 5,
    "CUSTOMER_NOT_FOUND", 8,
    "GOOGLE_ACCOUNT_DELETED", 9,
    "GOOGLE_ACCOUNT_COOKIE_INVALID", 10,
    "GOOGLE_ACCOUNT_USER_AND_ADS_USER_MISMATCH", 12,
    "LOGIN_COOKIE_REQUIRED", 13,
    "NOT_ADS_USER", 14,
    "OAUTH_TOKEN_INVALID", 15,
    "OAUTH_TOKEN_EXPIRED", 16,
    "OAUTH_TOKEN_DISABLED", 17,
    "OAUTH_TOKEN_REVOKED", 18,
    "OAUTH_TOKEN_HEADER_INVALID", 19,
    "LOGIN_COOKIE_INVALID", 20,
    "INVALID_EMAIL_ADDRESS", 21,
    "USER_ID_INVALID", 22,
    "TWO_STEP_VERIFICATION_NOT_ENROLLED", 23,
    "ADVANCED_PROTECTION_NOT_ENROLLED", 24,
    "GOOGLE_ACCOUNT_AUTHENTICATION_FAILED", 25,
    "ORGANIZATION_NOT_RECOGNIZED", 26,
    "ORGANIZATION_NOT_APPROVED", 27,
    "ORGANIZATION_NOT_ASSOCIATED_WITH_DEVELOPER_TOKEN", 28,
    "DEVELOPER_TOKEN_INVALID", 29,
  ]),
  authorization_error: new Set<string | number>([
    "USER_PERMISSION_DENIED", 2,
    "DEVELOPER_TOKEN_PROHIBITED", 4,
    "PROJECT_DISABLED", 5,
    "AUTHORIZATION_ERROR", 6,
    "ACTION_NOT_PERMITTED", 7,
    "INCOMPLETE_SIGNUP", 8,
    "MISSING_TOS", 9,
    "DEVELOPER_TOKEN_NOT_APPROVED", 10,
    "INVALID_LOGIN_CUSTOMER_ID_SERVING_CUSTOMER_ID_COMBINATION", 11,
    "SERVICE_ACCESS_DENIED", 12,
    "DEVELOPER_TOKEN_NOT_ON_ALLOWLIST", 13,
    "CUSTOMER_NOT_ENABLED", 24,
    "ACCESS_DENIED_FOR_ACCOUNT_TYPE", 25,
    "METRIC_ACCESS_DENIED", 26,
    "CLOUD_PROJECT_NOT_UNDER_ORGANIZATION", 27,
    "ACTION_NOT_PERMITTED_FOR_SUSPENDED_ACCOUNT", 28,
  ]),
  header_error: new Set<string | number>([
    "INVALID_LOGIN_CUSTOMER_ID", 3,
    "INVALID_LINKED_CUSTOMER_ID", 7,
  ]),
  field_error: new Set<string | number>([
    "REQUIRED", 2,
    "IMMUTABLE_FIELD", 3,
    "INVALID_VALUE", 4,
    "VALUE_MUST_BE_UNSET", 5,
    "REQUIRED_NONEMPTY_LIST", 6,
    "FIELD_CANNOT_BE_CLEARED", 7,
    "BLOCKED_VALUE", 9,
    "FIELD_CAN_ONLY_BE_CLEARED", 10,
  ]),
  request_error: new Set<string | number>([
    "RESOURCE_NAME_MISSING", 3,
    "RESOURCE_NAME_MALFORMED", 4,
    "OPERATION_REQUIRED", 5,
    "RESOURCE_NOT_FOUND", 6,
    "REQUIRED_FIELD_MISSING", 9,
    "IMMUTABLE_FIELD", 11,
    "TOO_MANY_MUTATE_OPERATIONS", 13,
    "CANNOT_BE_EXECUTED_BY_MANAGER_ACCOUNT", 14,
    "CANNOT_MODIFY_FOREIGN_FIELD", 15,
    "INVALID_CUSTOMER_ID", 16,
    "BAD_RESOURCE_ID", 17,
    "INVALID_ENUM_VALUE", 18,
    "DEVELOPER_TOKEN_PARAMETER_MISSING", 19,
    "LOGIN_CUSTOMER_ID_PARAMETER_MISSING", 20,
    "UNSUPPORTED_VERSION", 38,
    "CLOUD_PROJECT_NOT_FOUND", 39,
    // Intentionally EXCLUDED: UNSPECIFIED (0), UNKNOWN (1), RPC_DEADLINE_TOO_SHORT (33).
  ]),
  mutate_error: new Set<string | number>([
    "RESOURCE_NOT_FOUND", 3,
    "ID_EXISTS_IN_MULTIPLE_MUTATES", 7,
    "INCONSISTENT_FIELD_VALUES", 8,
    "MUTATE_NOT_ALLOWED", 9,
    "RESOURCE_NOT_IN_GOOGLE_ADS", 10,
    "RESOURCE_ALREADY_EXISTS", 11,
    "RESOURCE_DOES_NOT_SUPPORT_VALIDATE_ONLY", 12,
    "RESOURCE_READ_ONLY", 13,
    "OPERATION_DOES_NOT_SUPPORT_PARTIAL_FAILURE", 16,
  ]),
  operation_access_denied_error: new Set<string | number>([
    "ACTION_NOT_PERMITTED", 2,
    "CREATE_OPERATION_NOT_PERMITTED", 3,
    "REMOVE_OPERATION_NOT_PERMITTED", 4,
    "UPDATE_OPERATION_NOT_PERMITTED", 5,
    "MUTATE_ACTION_NOT_PERMITTED_FOR_CLIENT", 6,
    "OPERATION_NOT_PERMITTED_FOR_CAMPAIGN_TYPE", 7,
    "CREATE_AS_REMOVED_NOT_PERMITTED", 8,
    "OPERATION_NOT_PERMITTED_FOR_REMOVED_RESOURCE", 9,
    "OPERATION_NOT_PERMITTED_FOR_AD_GROUP_TYPE", 10,
    "MUTATE_NOT_PERMITTED_FOR_CUSTOMER", 11,
  ]),
});

// Maps canonical protobufjs camelCase error_code keys to their canonical snake_case allowlist keys.
const ADS_CANONICAL_ALLOWLIST_KEY: Readonly<Record<string, string>> = Object.freeze({
  campaign_budget_error: "campaign_budget_error",
  campaignBudgetError: "campaign_budget_error",
  authentication_error: "authentication_error",
  authenticationError: "authentication_error",
  authorization_error: "authorization_error",
  authorizationError: "authorization_error",
  header_error: "header_error",
  headerError: "header_error",
  field_error: "field_error",
  fieldError: "field_error",
  request_error: "request_error",
  requestError: "request_error",
  mutate_error: "mutate_error",
  mutateError: "mutate_error",
  operation_access_denied_error: "operation_access_denied_error",
  operationAccessDeniedError: "operation_access_denied_error",
});

// HTTP status codes from Google REST APIs (GTM/GA4) proving rejection prior to mutation.
const HTTP_PROVEN_NOT_APPLIED_CODES = new Set<number>([400, 401, 403, 404, 409, 412, 422]);

// HTTP status codes that are ambiguous / server / rate-limit errors -> OUTCOME_UNKNOWN for mutations.
const HTTP_AMBIGUOUS_CODES = new Set<number>([408, 429, 500, 502, 503, 504]);

const TRANSPORT_ERROR_CODES = new Set<string>([
  "ECONNRESET",
  "ETIMEDOUT",
  "ESOCKETTIMEDOUT",
  "EPIPE",
  "ECONNABORTED",
  "ENOTFOUND",
  "EAI_AGAIN",
  "ECONNREFUSED",
  "ERR_SOCKET_CLOSED",
  "UND_ERR_HEADERS_TIMEOUT",
  "UND_ERR_BODY_TIMEOUT",
  "UND_ERR_SOCKET",
]);

function safeReadProp(obj: unknown, key: string): unknown {
  if (!obj || typeof obj !== "object") return undefined;
  try {
    return (obj as Record<string, unknown>)[key];
  } catch {
    return undefined;
  }
}

function brandClassifiedError(
  provider: OperationProduct,
  result: ClassifiedProviderError,
): ClassifiedProviderError {
  Object.defineProperty(result, TRUSTED_CLASSIFIED_ERROR_BRAND, {
    value: provider,
    enumerable: false,
    writable: false,
    configurable: false,
  });
  return Object.freeze(result);
}

function getTrustedClassifiedProviderError(
  provider: OperationProduct,
  value: unknown,
): ClassifiedProviderError | null {
  if (!value || typeof value !== "object") return null;
  try {
    const desc = Object.getOwnPropertyDescriptor(value, TRUSTED_CLASSIFIED_ERROR_BRAND);
    if (!desc || !("value" in desc) || desc.value !== provider) {
      return null;
    }
    // Trusted instances are created and frozen exclusively by brandClassifiedError() in this module.
    return value as ClassifiedProviderError;
  } catch {
    return null;
  }
}

function isProvenPreDispatchTokenAcquisitionFailure(err: unknown, rawCode: unknown): boolean {
  const dispatched = safeReadProp(err, "dispatched");
  if (dispatched !== false) return false;
  const phase = safeReadProp(err, "phase");
  return phase === "token_acquisition" || rawCode === "TOKEN_ACQUISITION_FAILED";
}

function extractProviderRequestId(err: unknown): string | undefined {
  const direct = sanitizeOpaqueTraceId(safeReadProp(err, "request_id"));
  if (direct) return direct;

  const camel = sanitizeOpaqueTraceId(safeReadProp(err, "requestId"));
  if (camel) return camel;

  const metadata = safeReadProp(err, "metadata");
  if (metadata && typeof metadata === "object") {
    try {
      const getter = safeReadProp(metadata, "get");
      if (typeof getter === "function") {
        const vals = (getter as (k: string) => unknown).call(metadata, "request-id");
        if (Array.isArray(vals) && vals.length > 0) {
          const fromMeta = sanitizeOpaqueTraceId(vals[0]);
          if (fromMeta) return fromMeta;
        }
      }
    } catch {
      // Ignore hostile metadata objects.
    }
  }
  return undefined;
}

function extractHttpStatus(err: unknown, rawCode: unknown): number | undefined {
  const candidates: unknown[] = [
    safeReadProp(safeReadProp(err, "response"), "status"),
    safeReadProp(err, "status"),
    safeReadProp(err, "statusCode"),
    rawCode,
  ];
  for (const c of candidates) {
    if (typeof c === "number" && Number.isInteger(c) && c >= 100 && c <= 599) {
      return c;
    }
    if (typeof c === "string" && /^\d{3}$/.test(c)) {
      const parsed = Number.parseInt(c, 10);
      if (parsed >= 100 && parsed <= 599) return parsed;
    }
  }
  return undefined;
}

function extractGrpcCode(rawCode: unknown): number | undefined {
  if (typeof rawCode === "number" && Number.isInteger(rawCode) && rawCode >= 0 && rawCode <= 16) {
    return rawCode;
  }
  return undefined;
}

function extractTransportErrorCode(err: unknown, rawCode: unknown): string | undefined {
  const name = safeReadProp(err, "name");
  if (name === "AbortError" || name === "TimeoutError") return String(name);
  if (typeof rawCode === "string" && TRANSPORT_ERROR_CODES.has(rawCode)) return rawCode;
  const cause = safeReadProp(err, "cause");
  if (cause) {
    const causeName = safeReadProp(cause, "name");
    if (causeName === "AbortError" || causeName === "TimeoutError") return String(causeName);
    const causeCode = safeReadProp(cause, "code");
    if (typeof causeCode === "string" && TRANSPORT_ERROR_CODES.has(causeCode)) return causeCode;
  }
  return undefined;
}

function classifyGoogleAdsFailureObject(err: unknown): { provenNotApplied: boolean; reasonCode: string } | null {
  const errorsArr = safeReadProp(err, "errors");
  if (!Array.isArray(errorsArr) || errorsArr.length === 0) return null;
  // Fail closed when error list exceeds inspection cap so tail internal/quota errors are never ignored.
  if (errorsArr.length > 20) {
    return { provenNotApplied: false, reasonCode: "ADS_FAILURE_TOO_MANY_ERRORS" };
  }

  let sawDeterministicRejection = false;
  for (let i = 0; i < errorsArr.length; i++) {
    const entry = errorsArr[i];
    const snakeErrorCode = safeReadProp(entry, "error_code");
    const camelErrorCode = safeReadProp(entry, "errorCode");
    if (snakeErrorCode !== undefined && camelErrorCode !== undefined) {
      return { provenNotApplied: false, reasonCode: "ADS_FAILURE_AMBIGUOUS_ERROR_CODE" };
    }
    const errorCodeObj = snakeErrorCode !== undefined ? snakeErrorCode : camelErrorCode;
    if (!errorCodeObj || typeof errorCodeObj !== "object" || Array.isArray(errorCodeObj)) {
      return { provenNotApplied: false, reasonCode: "ADS_FAILURE_UNCLASSIFIED" };
    }
    let keys: string[];
    try {
      keys = Object.keys(errorCodeObj);
    } catch {
      return { provenNotApplied: false, reasonCode: "ADS_FAILURE_HOSTILE_ERROR_CODE" };
    }
    if (keys.length === 0) {
      return { provenNotApplied: false, reasonCode: "ADS_FAILURE_EMPTY_ERROR_CODE" };
    }
    // Google Ads protobuf ErrorCode.error_code is a oneof: more than one own enumerable key
    // is malformed/ambiguous and must fail closed even if individual keys are allowlisted.
    if (keys.length > 1) {
      return { provenNotApplied: false, reasonCode: "ADS_FAILURE_MULTIPLE_ERROR_CODES" };
    }
    const k = keys[0];
    if (Object.prototype.hasOwnProperty.call(ADS_AMBIGUOUS_FAMILY_REASON, k)) {
      return { provenNotApplied: false, reasonCode: ADS_AMBIGUOUS_FAMILY_REASON[k] };
    }
    if (!Object.prototype.hasOwnProperty.call(ADS_CANONICAL_ALLOWLIST_KEY, k)) {
      return { provenNotApplied: false, reasonCode: "ADS_FAILURE_UNALLOWED_FAMILY" };
    }
    const canonicalFamily = ADS_CANONICAL_ALLOWLIST_KEY[k];
    const allowedValues = ADS_ALLOWLISTED_REJECT_VALUES[canonicalFamily];
    // Single-read of enum value for this key; reject UNSPECIFIED (0), UNKNOWN (1),
    // RPC_DEADLINE_TOO_SHORT (33), and any unrecognized string/number/type fail-closed.
    const rawVal = safeReadProp(errorCodeObj, k);
    if (
      (typeof rawVal !== "string" && typeof rawVal !== "number") ||
      !allowedValues.has(rawVal)
    ) {
      return { provenNotApplied: false, reasonCode: "ADS_FAILURE_UNALLOWED_ENUM_VALUE" };
    }
    sawDeterministicRejection = true;
  }

  return sawDeterministicRejection
    ? { provenNotApplied: true, reasonCode: "ADS_FAILURE_REJECTED" }
    : { provenNotApplied: false, reasonCode: "ADS_FAILURE_AMBIGUOUS" };
}

export function isClassifiedProviderError(value: unknown): value is ClassifiedProviderError {
  if (!value || typeof value !== "object") return false;
  try {
    const desc = Object.getOwnPropertyDescriptor(value, TRUSTED_CLASSIFIED_ERROR_BRAND);
    return Boolean(
      desc &&
        "value" in desc &&
        (desc.value === "ads" || desc.value === "gtm" || desc.value === "ga4"),
    );
  } catch {
    return false;
  }
}

/**
 * Classifies a provider mutation error into PROVEN_NOT_APPLIED vs OUTCOME_UNKNOWN.
 * Defaults strictly to OUTCOME_UNKNOWN on any ambiguous, network, timeout, 5xx, forged, or unknown error.
 */
export function classifyProviderError(
  provider: OperationProduct,
  err: unknown,
): ClassifiedProviderError {
  const trusted = getTrustedClassifiedProviderError(provider, err);
  if (trusted) {
    return trusted;
  }

  const redactedOut = redactError(err, { boundary: "changelog" });
  const providerRequestId = extractProviderRequestId(err);
  const rawCode = safeReadProp(err, "code");
  const base = {
    providerRequestId,
    safeMessage: redactedOut.message,
    redacted: redactedOut.redacted || redactedOut.failedClosed,
  };

  // Token acquisition failure is PROVEN_NOT_APPLIED ONLY when structured proof shows
  // the mutation request was never dispatched (dispatched === false).
  if (isProvenPreDispatchTokenAcquisitionFailure(err, rawCode)) {
    return brandClassifiedError(provider, {
      ...base,
      kind: "PROVEN_NOT_APPLIED",
      reasonCode: "PRE_DISPATCH_TOKEN_ACQUISITION_FAILED",
      retryableForReadOnly: false,
    });
  }

  // Transport / abort errors are always ambiguous after transmission.
  const transportCode = extractTransportErrorCode(err, rawCode);
  if (transportCode) {
    return brandClassifiedError(provider, {
      ...base,
      kind: "OUTCOME_UNKNOWN",
      reasonCode: `TRANSPORT_${transportCode.toUpperCase()}`,
      retryableForReadOnly: true,
    });
  }

  if (provider === "ads") {
    // Check ambiguous gRPC transport/server codes BEFORE inspecting any attached `errors` array
    // so an UNAVAILABLE / DEADLINE_EXCEEDED / INTERNAL error can never be downgraded to PROVEN_NOT_APPLIED.
    const grpcCode = extractGrpcCode(rawCode);
    if (grpcCode !== undefined && grpcCode in GRPC_AMBIGUOUS_CODES) {
      return brandClassifiedError(provider, {
        ...base,
        kind: "OUTCOME_UNKNOWN",
        reasonCode: GRPC_AMBIGUOUS_CODES[grpcCode],
        retryableForReadOnly: grpcCode === 4 || grpcCode === 8 || grpcCode === 14,
      });
    }

    const adsFailure = classifyGoogleAdsFailureObject(err);
    if (adsFailure) {
      return brandClassifiedError(provider, {
        ...base,
        kind: adsFailure.provenNotApplied ? "PROVEN_NOT_APPLIED" : "OUTCOME_UNKNOWN",
        reasonCode: adsFailure.reasonCode,
        retryableForReadOnly: !adsFailure.provenNotApplied,
      });
    }

    if (grpcCode !== undefined && GRPC_PROVEN_NOT_APPLIED_CODES.has(grpcCode)) {
      return brandClassifiedError(provider, {
        ...base,
        kind: "PROVEN_NOT_APPLIED",
        reasonCode: `GRPC_STATUS_${grpcCode}`,
        retryableForReadOnly: false,
      });
    }

    return brandClassifiedError(provider, {
      ...base,
      kind: "OUTCOME_UNKNOWN",
      reasonCode: "ADS_UNKNOWN_ERROR",
      retryableForReadOnly: false,
    });
  }

  // GTM and GA4 Admin use HTTP/REST via googleapis / gaxios.
  const httpStatus = extractHttpStatus(err, rawCode);
  if (httpStatus !== undefined) {
    if (HTTP_PROVEN_NOT_APPLIED_CODES.has(httpStatus)) {
      return brandClassifiedError(provider, {
        ...base,
        kind: "PROVEN_NOT_APPLIED",
        reasonCode: `HTTP_${httpStatus}`,
        retryableForReadOnly: false,
      });
    }
    if (HTTP_AMBIGUOUS_CODES.has(httpStatus)) {
      return brandClassifiedError(provider, {
        ...base,
        kind: "OUTCOME_UNKNOWN",
        reasonCode: `HTTP_${httpStatus}`,
        retryableForReadOnly: true,
      });
    }
  }

  return brandClassifiedError(provider, {
    ...base,
    kind: "OUTCOME_UNKNOWN",
    reasonCode: `${provider.toUpperCase()}_UNKNOWN_ERROR`,
    retryableForReadOnly: false,
  });
}
