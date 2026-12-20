// Standalone centralized secret redaction engine (P3.1.1 + P3.1.1.2 security remediations).
// Pure, non-mutating, deterministic, bounded, single-read TOCTOU-safe, and fail-closed.
// Zero external dependencies; uses Node.js built-ins and ES2022 standard primitives only.

import { types } from "node:util";

export type RedactionBoundary =
  | "mcp_response"
  | "error"
  | "changelog"
  | "cli_output"
  | "oauth_diagnostic"
  | "report_export"
  | "audit_log";

export type EncodedDetectionMode = "off" | "detect_and_redact";

export interface RedactionLimits {
  /** Max object/array traversal depth before emitting [REDACTED:DEPTH_LIMIT]. Default: 16 */
  maxDepth: number;
  /** Max total visited object/array nodes or enumerated entries before fail-closed truncation. Default: 10_000 */
  maxNodes: number;
  /** Max UTF-8 bytes emitted per individual string leaf. Default: 262_144 (256 KiB) */
  maxStringBytes: number;
  /**
   * Approximate internal traversal/work byte budget (fast heuristic guard against unbounded traversal).
   * Not an exact JSON serialization ceiling; use `maxSerializedBytes` for strict UTF-8 JSON output bounds.
   * Default: 2_097_152 (2 MiB)
   */
  maxTraversalBytes: number;
  /**
   * Strict maximum UTF-8 byte length of `JSON.stringify(result.value)`.
   * Guaranteed invariant when `maxSerializedBytes >= MIN_SERIALIZED_BYTES` (25):
   *   `Buffer.byteLength(JSON.stringify(result.value), "utf8") <= maxSerializedBytes`
   * Budgets smaller than `MIN_SERIALIZED_BYTES` (25) cannot fit the serialized root fallback marker
   * `"[REDACTED:OUTPUT_LIMIT]"` and fail closed immediately without traversing input.
   * Default: 2_097_152 (2 MiB)
   */
  maxSerializedBytes: number;
  /**
   * @deprecated Compatibility alias for `maxSerializedBytes`. When supplied without `maxSerializedBytes`,
   * enforces `maxSerializedBytes` strictly.
   */
  maxOutputBytes?: number;
  /** Max percent-decoding passes in shadow detection (capped at 2). Default: 2 */
  maxPercentDecodeDepth: number;
}

export interface KeyPolicy {
  /** Normalized keys never redacted by key name alone (value scanners still run). */
  allowlist: ReadonlySet<string>;
  /** Normalized keys always redacted when matching exactly. */
  exactDenylist: ReadonlySet<string>;
  /** Normalized suffixes redacted ONLY when key.length > suffix.length and not in allowlist. */
  suffixDenylist: readonly string[];
  /** Inspect `{ key: string, value: unknown }` pair objects (e.g., GTM tag/variable parameters). Default: true */
  inspectKeyValuePairs: boolean;
}

export interface RedactionOptions {
  boundary: RedactionBoundary;
  limits?: Partial<RedactionLimits>;
  keyPolicy?: Partial<KeyPolicy>;
  /** Encoded secret detection via read-only shadow copies. Default: "detect_and_redact" */
  encodedDetection?: EncodedDetectionMode;
  /** Preserve existing changelog `<N bytes>` convention for Buffer/Uint8Array. Default: true for "changelog", false otherwise */
  preserveByteSizeMarkers?: boolean;
  /** Preserve valid opaque SecretRefEnvelope records without redacting their reference URI. Default: true */
  preserveSecretRefs?: boolean;
}

export type FindingSource =
  | "key"
  | "key_value_pair"
  | "value_direct"
  | "value_url"
  | "value_encoded_shadow"
  | "limit"
  | "error";

export interface RedactionFinding {
  readonly boundary: RedactionBoundary;
  readonly path: string;
  readonly rule: string;
  readonly source: FindingSource;
}

export interface RedactionResult<T = unknown> {
  readonly value: T;
  readonly redacted: boolean;
  readonly findings: readonly RedactionFinding[];
  readonly truncatedOrFailedClosed: boolean;
}

/** Opaque secret reference envelope for future Vault/KMS-backed configs. Never holds raw secret bytes. */
export interface SecretRefEnvelope {
  readonly __secretRef: true;
  readonly ref: string;
  readonly kind: string;
}

export interface UrlRedactionOptions {
  /** Max nested percent-decode depth for URL-in-URL parameter/fragment inspection (capped at 2). Default: 2 */
  maxNestedDecodeDepth?: number;
  /** Redact sensitive fragment key-value pairs and raw tokens independently of query params. Default: true */
  redactFragments?: boolean;
  /** Support relative URLs (/path?code=...#access_token=...) via stripped synthetic origin. Default: true */
  allowRelative?: boolean;
  /**
   * When true, malformed URLs fail closed to `[REDACTED:MALFORMED_URL]`.
   * Defaults to true for sensitive diagnostic boundaries (`oauth_diagnostic`, `audit_log`, `error`).
   */
  failClosedOnMalformed?: boolean;
  /** Boundary tag attached to findings. Default: "oauth_diagnostic" */
  boundary?: RedactionBoundary;
  /** Path label attached to findings. Default: "$" */
  path?: string;
}

export interface UrlRedactionResult {
  readonly value: string;
  readonly redacted: boolean;
  readonly mode: "absolute" | "relative" | "malformed_fallback" | "failed_closed";
  readonly findings: readonly RedactionFinding[];
}

export interface SafeErrorExtractionOptions {
  /** Max nested Error.cause chain depth. Default: 5 */
  maxCauseDepth?: number;
  /** Max items read from SDK errors[] arrays. Default: 20 */
  maxErrorEntries?: number;
  /** Max final formatted error message UTF-8 bytes. Default: 8192 */
  maxMessageBytes?: number;
  /** Boundary tag attached to findings. Default: "error" */
  boundary?: RedactionBoundary;
}

export interface RedactedErrorOutput {
  readonly message: string;
  readonly redacted: boolean;
  readonly findings: readonly RedactionFinding[];
  readonly failedClosed: boolean;
}

export const REDACTION_MARKER_PREFIX = "[REDACTED:";
export const ROOT_OUTPUT_LIMIT_MARKER = "[REDACTED:OUTPUT_LIMIT]";
/** Minimum valid `maxSerializedBytes`: exact UTF-8 byte length of `JSON.stringify("[REDACTED:OUTPUT_LIMIT]")` (25 bytes). */
export const MIN_SERIALIZED_BYTES = Buffer.byteLength(JSON.stringify(ROOT_OUTPUT_LIMIT_MARKER), "utf8");

export const DEFAULT_REDACTION_LIMITS: Readonly<Omit<RedactionLimits, "maxOutputBytes">> = Object.freeze({
  maxDepth: 16,
  maxNodes: 10_000,
  maxStringBytes: 262_144,
  maxTraversalBytes: 2_097_152,
  maxSerializedBytes: 2_097_152,
  maxPercentDecodeDepth: 2,
});

export const DEFAULT_KEY_ALLOWLIST: ReadonlySet<string> = new Set([
  // Token count / LLM telemetry
  "tokencount",
  "maxtokens",
  "totaltokens",
  "prompttokens",
  "completiontokens",
  "inputtokens",
  "outputtokens",
  // Google Ads / GA4 / GTM / marketing domain fields
  "keyword",
  "keywords",
  "keywordtext",
  "keywordid",
  "keywordmatchtype",
  "primarykey",
  "foreignkey",
  "keyevent",
  "keyevents",
  "keyeventname",
  "customkey",
  "groupkey",
  "sortkey",
  "comparisonkey",
  "dedupkey",
  "canonicalkey",
  "parametername",
  "displayname",
  "eventname",
  "countingmethod",
  "adgroup",
  "campaign",
  "resourcename",
  // Cryptographic public metadata, key IDs, and SHA-256 digests
  "keyid",
  "signerkeyid",
  "expectedkeyid",
  "replacementkeyid",
  "activekeyids",
  "revokedkeyids",
  "publickey",
  "publickeypem",
  "trustedpublickeypem",
  "publickeyfingerprint",
  "reportsha256",
  "evidencesetsha256",
  "graphsha256",
  "rawsha256",
  "filteredsha256",
  "previoushash",
  "entryhash",
  "snapshotsha256",
  "checkpointsha256",
  "sanitizedexportsha256",
  "originalreportsha256",
  "digest",
  "sha256",
  // Non-secret auth/secret descriptors
  "tokenuri",
  "tokentype",
  "authtype",
  "secretname",
  "secretref",
  "kmskeyname",
]);

export const DEFAULT_EXACT_SENSITIVE_KEYS: ReadonlySet<string> = new Set([
  "password",
  "passwd",
  "pwd",
  "passphrase",
  "secret",
  "clientsecret",
  "apisecret",
  "webhooksecret",
  "sharedsecret",
  "signingsecret",
  "accesstoken",
  "refreshtoken",
  "idtoken",
  "authtoken",
  "oauthtoken",
  "bearertoken",
  "sessiontoken",
  "csrftoken",
  "xsrftoken",
  "developertoken",
  "apikey",
  "xapikey",
  "xgoogapikey",
  "privatekey",
  "privatekeypem",
  "signingkey",
  "encryptionkey",
  "secretkey",
  "accesskey",
  "accesskeyid",
  "secretaccesskey",
  "serviceaccountkey",
  "authorization",
  "proxyauthorization",
  "cookie",
  "setcookie",
  "sessionid",
  "codeverifier",
  "codechallenge",
  "authcode",
  "authorizationcode",
  "oauthcode",
  "credentials",
  "credential",
]);

// Ordered longest-first for deterministic suffix matching.
export const DEFAULT_SUFFIX_SENSITIVE_KEYS: readonly string[] = Object.freeze([
  "developertoken",
  "privatekeypem",
  "codechallenge",
  "codeverifier",
  "refreshtoken",
  "sessiontoken",
  "accesstoken",
  "bearertoken",
  "privatekey",
  "signingkey",
  "passphrase",
  "authtoken",
  "password",
  "idtoken",
  "apikey",
  "passwd",
  "secret",
]);

// URL query / fragment parameter keys that are sensitive in URL contexts even when short.
const URL_SENSITIVE_PARAM_KEYS: ReadonlySet<string> = new Set([
  ...DEFAULT_EXACT_SENSITIVE_KEYS,
  "key",
  "token",
  "sig",
  "signature",
  "state",
  "code",
  "auth",
  "jwt",
  "session",
  "sid",
]);

const SENSITIVE_DIAGNOSTIC_BOUNDARIES: ReadonlySet<RedactionBoundary> = new Set([
  "oauth_diagnostic",
  "audit_log",
  "error",
]);

const FORBIDDEN_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const SAFE_SECRET_REF_URI = /^(?:sm|kms|vault|arn|gcp-secret):\/\/[A-Za-z0-9._:/@-]{3,512}$/;
const SAFE_SECRET_REF_KIND = /^[A-Za-z0-9_.-]{1,64}$/;
const SAFE_IDENTIFIER_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const RELATIVE_SENTINEL_ORIGIN = "http://relative.invalid";
const CONTROL_CHARS_RE = /[\u0000-\u001F\u007F]/;

// Overlap window beyond maxStringBytes so secrets straddling the cut boundary are fully detected before truncation.
const TRUNCATION_OVERLAP_BYTES = 2048;

// Incomplete secret prefixes that must never be left exposed at a string truncation boundary (SR-07).
const PARTIAL_SECRET_TAIL_RE =
  /(?:ya29\.[A-Za-z0-9._-]{0,512}|1\/\/[0-9A-Za-z_-]{0,512}|AIza[0-9A-Za-z_-]{0,40}|GOCSPX-[0-9A-Za-z_-]{0,128}|eyJ[A-Za-z0-9._-]{0,2048}|(?:Authorization|Proxy-Authorization)[ \t]{0,8}:[ \t]{0,8}(?:Bearer|Basic|Token)[ \t]{0,8}[A-Za-z0-9._~+/=-]{0,2048}|Bearer[ \t]{1,8}[A-Za-z0-9._~+/=-]{0,2048}|-----BEGIN[A-Z0-9 -]{0,48}|(?:client[_-]?secret|api[_-]?secret|webhook[_-]?secret|access[_-]?token|refresh[_-]?token|developer[_-]?token|api[_-]?key|private[_-]?key|code[_-]?verifier|password|passwd|passphrase)[ \t]{0,4}[:=][ \t]{0,4}["']?[^\s"'&,;<>()[\]{}]{0,512})$/i;

// Zero-width & format-control characters used in obfuscation.
const ZERO_WIDTH_RE = /[\u200B-\u200F\u2060\uFEFF\u00AD]/g;
const HAS_ZERO_WIDTH_RE = /[\u200B-\u200F\u2060\uFEFF\u00AD]/;
const HAS_JSON_ESCAPE_RE = /\\(?:n|r|t|"|\/|\\|u[0-9A-Fa-f]{4})/;
const HAS_PERCENT_RE = /%[0-9A-Fa-f]{2}/;

interface DirectPattern {
  readonly id: string;
  readonly marker: string;
  readonly regex: RegExp;
  readonly trimTrailingDot?: boolean;
  readonly preservePrefixGroup?: boolean;
}

// Strictly linear (bounded quantifier, non-overlapping) direct secret patterns.
const DIRECT_PATTERNS: readonly DirectPattern[] = Object.freeze([
  {
    id: "GOOGLE_OAUTH_ACCESS_TOKEN",
    marker: "[REDACTED:GOOGLE_ACCESS_TOKEN]",
    regex: /(?<![A-Za-z0-9_-])ya29\.[A-Za-z0-9_-][A-Za-z0-9._-]{19,511}/g,
    trimTrailingDot: true,
  },
  {
    id: "GOOGLE_OAUTH_REFRESH_TOKEN",
    marker: "[REDACTED:GOOGLE_REFRESH_TOKEN]",
    regex: /(?<![A-Za-z0-9_-])1\/\/[0-9A-Za-z_-]{20,512}/g,
  },
  {
    id: "GOOGLE_API_KEY",
    marker: "[REDACTED:GOOGLE_API_KEY]",
    regex: /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "GOOGLE_OAUTH_CLIENT_SECRET",
    marker: "[REDACTED:GOOGLE_CLIENT_SECRET]",
    regex: /(?<![A-Za-z0-9_-])GOCSPX-[0-9A-Za-z_-]{16,128}/g,
  },
  {
    id: "JWT",
    marker: "[REDACTED:JWT]",
    regex: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,512}\.eyJ[A-Za-z0-9_-]{8,2048}\.[A-Za-z0-9_-]{16,512}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "AUTH_HEADER",
    marker: "[REDACTED:AUTH_HEADER]",
    regex: /(?<![A-Za-z0-9-])(?:Authorization|Proxy-Authorization)[ \t]{0,8}:[ \t]{0,8}(?:Bearer|Basic|Token)[ \t]{1,8}[A-Za-z0-9._~+/=-]{8,2048}/gi,
  },
  {
    id: "AUTH_HEADER",
    marker: "[REDACTED:AUTH_HEADER]",
    regex: /(?<![A-Za-z0-9-])Bearer[ \t]{1,8}(?!\[REDACTED:)[A-Za-z0-9._~+/=-]{20,2048}/gi,
  },
  {
    id: "INLINE_SECRET",
    marker: "[REDACTED:INLINE_SECRET]",
    regex: /((?<![A-Za-z0-9_.-])(?:client[_-]?secret|api[_-]?secret|webhook[_-]?secret|shared[_-]?secret|signing[_-]?secret|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|oauth[_-]?token|bearer[_-]?token|session[_-]?token|csrf[_-]?token|xsrf[_-]?token|developer[_-]?token|api[_-]?key|x-api-key|x-goog-api-key|private[_-]?key|secret[_-]?key|secret[_-]?access[_-]?key|code[_-]?verifier|auth[_-]?code|authorization[_-]?code|oauth[_-]?code|passphrase|password|passwd)[ \t]{0,4}[:=][ \t]{0,4}["']?)(?!\[REDACTED:)[^\s"'&,;<>()[\]{}]{8,512}/gi,
    preservePrefixGroup: true,
  },
]);

// Embedded URL matchers allow atomic [REDACTED:...] markers (AUD-04 idempotency) and balanced parentheses (SR-06).
// Alternatives are disjoint on first character ('[' vs non-'['), preventing catastrophic backtracking.
const EXACT_REDACTION_MARKER_RE = /^\[REDACTED:[A-Z0-9_:]+\]$/;
const EMBEDDED_ABS_URL_RE = /[a-z][a-z0-9+.-]{1,15}:\/\/(?:\[REDACTED:[A-Z0-9_:]+\]|[^\s"'<>[\]{}])+/gi;
const EMBEDDED_REL_URL_RE =
  /(^|[\s"'(=])((?:\.\.?\/|\/)(?:\[REDACTED:[A-Z0-9_:]+\]|[^\s"'<>[\]{}?#])*[?#](?:\[REDACTED:[A-Z0-9_:]+\]|[^\s"'<>[\]{}])+)/g;

export function normalizeKeyName(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, "");
}

interface ResolvedLimits {
  readonly maxDepth: number;
  readonly maxNodes: number;
  readonly maxStringBytes: number;
  readonly maxTraversalBytes: number;
  readonly maxSerializedBytes: number;
  readonly invalidSerializedBudget: boolean;
  readonly maxPercentDecodeDepth: number;
}

function resolveLimits(partial?: Partial<RedactionLimits>): ResolvedLimits {
  const clamp = (v: number | undefined, def: number, min: number, max: number) =>
    typeof v === "number" && Number.isFinite(v) ? Math.max(min, Math.min(max, Math.floor(v))) : def;

  const rawSerialized = partial?.maxSerializedBytes !== undefined ? partial.maxSerializedBytes : partial?.maxOutputBytes;
  let maxSerializedBytes = DEFAULT_REDACTION_LIMITS.maxSerializedBytes;
  let invalidSerializedBudget = false;
  if (rawSerialized !== undefined) {
    if (typeof rawSerialized !== "number" || !Number.isFinite(rawSerialized) || Math.floor(rawSerialized) < MIN_SERIALIZED_BYTES) {
      invalidSerializedBudget = true;
      maxSerializedBytes = MIN_SERIALIZED_BYTES;
    } else {
      maxSerializedBytes = Math.min(67_108_864, Math.floor(rawSerialized));
    }
  }

  return {
    maxDepth: clamp(partial?.maxDepth, DEFAULT_REDACTION_LIMITS.maxDepth, 1, 64),
    maxNodes: clamp(partial?.maxNodes, DEFAULT_REDACTION_LIMITS.maxNodes, 1, 1_000_000),
    maxStringBytes: clamp(partial?.maxStringBytes, DEFAULT_REDACTION_LIMITS.maxStringBytes, 64, 16_777_216),
    maxTraversalBytes: clamp(partial?.maxTraversalBytes, DEFAULT_REDACTION_LIMITS.maxTraversalBytes, 128, 67_108_864),
    maxSerializedBytes,
    invalidSerializedBudget,
    maxPercentDecodeDepth: clamp(partial?.maxPercentDecodeDepth, DEFAULT_REDACTION_LIMITS.maxPercentDecodeDepth, 0, 2),
  };
}

function resolveKeyPolicy(partial?: Partial<KeyPolicy>): KeyPolicy {
  return {
    allowlist: partial?.allowlist ?? DEFAULT_KEY_ALLOWLIST,
    exactDenylist: partial?.exactDenylist ?? DEFAULT_EXACT_SENSITIVE_KEYS,
    suffixDenylist: partial?.suffixDenylist ?? DEFAULT_SUFFIX_SENSITIVE_KEYS,
    inspectKeyValuePairs: partial?.inspectKeyValuePairs ?? true,
  };
}

export function classifyKey(
  key: string,
  policy: KeyPolicy = resolveKeyPolicy(),
): { sensitive: boolean; normalized: string; matchedRule?: string } {
  const normalized = normalizeKeyName(key);
  if (!normalized) return { sensitive: false, normalized };
  if (policy.allowlist.has(normalized)) return { sensitive: false, normalized };
  if (policy.exactDenylist.has(normalized)) {
    return { sensitive: true, normalized, matchedRule: normalized };
  }
  for (const suffix of policy.suffixDenylist) {
    if (normalized.length > suffix.length && normalized.endsWith(suffix)) {
      return { sensitive: true, normalized, matchedRule: suffix };
    }
  }
  return { sensitive: false, normalized };
}

function classifyUrlParamKey(key: string): { sensitive: boolean; normalized: string } {
  const normalized = normalizeKeyName(key);
  if (!normalized) return { sensitive: false, normalized };
  if (DEFAULT_KEY_ALLOWLIST.has(normalized)) return { sensitive: false, normalized };
  if (URL_SENSITIVE_PARAM_KEYS.has(normalized)) return { sensitive: true, normalized };
  for (const suffix of DEFAULT_SUFFIX_SENSITIVE_KEYS) {
    if (normalized.length > suffix.length && normalized.endsWith(suffix)) {
      return { sensitive: true, normalized };
    }
  }
  return { sensitive: false, normalized };
}

function utf8ByteLength(s: string): number {
  return Buffer.byteLength(s, "utf8");
}

/**
 * Maximum string length eligible for the JS printable-ASCII fast path in jsonStringByteLength().
 * Above this threshold, defer directly to native V8 JSON.stringify + Buffer.byteLength to avoid
 * scanning tens of kilobytes before encountering a late quote/escape character (AUDIT-03).
 */
const JSON_STRING_ASCII_FAST_PATH_MAX_LEN = 4096;

/**
 * Exact UTF-8 byte length of a JSON-serialized string (accounts for quotes, escapes, control chars, Unicode).
 * Safe ASCII fast path (AUD-05 / AUDIT-03): for strings <= 4096 chars, printable ASCII 0x20..0x7E
 * excluding '"' (0x22) and '\\' (0x5C) is never escaped by JSON.stringify and is 1 byte per code unit
 * in UTF-8, so exact byte length is s.length + 2.
 */
function jsonStringByteLength(s: string): number {
  const len = s.length;
  if (len > JSON_STRING_ASCII_FAST_PATH_MAX_LEN) {
    return Buffer.byteLength(JSON.stringify(s), "utf8");
  }
  for (let i = 0; i < len; i++) {
    const ch = s.charCodeAt(i);
    if (ch < 0x20 || ch > 0x7e || ch === 0x22 || ch === 0x5c) {
      return Buffer.byteLength(JSON.stringify(s), "utf8");
    }
  }
  return len + 2;
}

function measureSerializedJsonUtf8Bytes(value: unknown): number | null {
  try {
    const serialized = JSON.stringify(value);
    if (serialized === undefined) return 0;
    return Buffer.byteLength(serialized, "utf8");
  } catch {
    return null;
  }
}

const ARRAY_OUTPUT_SENTINEL_BYTES = jsonStringByteLength(ROOT_OUTPUT_LIMIT_MARKER); // 25
const SANITIZATION_ERROR_MARKER = "[REDACTED:SANITIZATION_ERROR]";
const SANITIZATION_ERROR_MARKER_BYTES = jsonStringByteLength(SANITIZATION_ERROR_MARKER); // 31
const ARRAY_NODE_SENTINEL_BYTES = jsonStringByteLength("[REDACTED:NODE_LIMIT]");
const ARRAY_SPARSE_SENTINEL_BYTES = jsonStringByteLength("[REDACTED:SPARSE_ARRAY_COMPACTED]");
const OBJ_TRUNCATED_KEY_BYTES = jsonStringByteLength("__truncated") + 1; // "\"__truncated\":" = 14
const OBJ_OUTPUT_SENTINEL_PROP_BYTES = OBJ_TRUNCATED_KEY_BYTES + ARRAY_OUTPUT_SENTINEL_BYTES; // 39
const OBJ_NODE_SENTINEL_PROP_BYTES = OBJ_TRUNCATED_KEY_BYTES + ARRAY_NODE_SENTINEL_BYTES;
const BUDGET_EXCEEDED = Symbol("REDACTION_BUDGET_EXCEEDED");

function truncateUtf8ByBytes(s: string, maxBytes: number): string {
  if (utf8ByteLength(s) <= maxBytes) return s;
  let bytes = 0;
  let i = 0;
  while (i < s.length) {
    const code = s.codePointAt(i)!;
    const charLen = code > 0xffff ? 2 : 1;
    const charBytes = code <= 0x7f ? 1 : code <= 0x7ff ? 2 : code <= 0xffff ? 3 : 4;
    if (bytes + charBytes > maxBytes) break;
    bytes += charBytes;
    i += charLen;
  }
  return s.slice(0, i);
}

/** Linear, zero-backtracking PEM private key scanner (ignores PUBLIC KEY PEM blocks). */
function redactPrivateKeyPems(input: string): { value: string; count: number } {
  const BEGIN = "-----BEGIN ";
  let pos = 0;
  let idx = input.indexOf(BEGIN, pos);
  if (idx === -1) return { value: input, count: 0 };

  let out = "";
  let count = 0;
  while (idx !== -1) {
    const headerClose = input.indexOf("-----", idx + BEGIN.length);
    if (headerClose === -1 || headerClose - idx > 64) {
      out += input.slice(pos, idx + BEGIN.length);
      pos = idx + BEGIN.length;
      idx = input.indexOf(BEGIN, pos);
      continue;
    }

    const label = input.slice(idx + BEGIN.length, headerClose);
    if (!/^[A-Z0-9 ]{0,32}PRIVATE KEY$/.test(label)) {
      out += input.slice(pos, headerClose + 5);
      pos = headerClose + 5;
      idx = input.indexOf(BEGIN, pos);
      continue;
    }

    const bodyStart = headerClose + 5;
    const endMarker = `-----END ${label}-----`;
    const endIdx = input.indexOf(endMarker, bodyStart);

    out += input.slice(pos, idx);
    out += "[REDACTED:PEM_PRIVATE_KEY]";
    count++;

    if (endIdx !== -1 && endIdx - bodyStart <= 32_768) {
      pos = endIdx + endMarker.length;
    } else {
      // Truncated private key PEM: advance linearly past contiguous base64/whitespace body (capped at 4096 chars).
      let cursor = bodyStart;
      const limit = Math.min(input.length, bodyStart + 4096);
      while (cursor < limit) {
        const ch = input.charCodeAt(cursor);
        const isBodyChar =
          (ch >= 65 && ch <= 90) ||
          (ch >= 97 && ch <= 122) ||
          (ch >= 48 && ch <= 57) ||
          ch === 43 ||
          ch === 47 ||
          ch === 61 ||
          ch === 10 ||
          ch === 13 ||
          ch === 32 ||
          ch === 9;
        if (!isBodyChar) break;
        cursor++;
      }
      pos = cursor;
    }

    idx = input.indexOf(BEGIN, pos);
  }

  out += input.slice(pos);
  return { value: out, count };
}

function applyDirectPatterns(
  input: string,
  boundary: RedactionBoundary,
  path: string,
  source: FindingSource,
): { value: string; redacted: boolean; findings: RedactionFinding[]; matchedRuleIds: string[] } {
  const findings: RedactionFinding[] = [];
  const matchedRuleIds: string[] = [];

  const pem = redactPrivateKeyPems(input);
  let current = pem.value;
  if (pem.count > 0) {
    matchedRuleIds.push("PEM_PRIVATE_KEY");
    findings.push({ boundary, path, rule: "VALUE:PEM_PRIVATE_KEY", source });
  }

  for (const pat of DIRECT_PATTERNS) {
    pat.regex.lastIndex = 0;
    let matched = false;
    current = current.replace(pat.regex, (...args) => {
      const fullMatch = args[0] as string;
      matched = true;
      if (pat.preservePrefixGroup) {
        const prefix = args[1] as string;
        return `${prefix}${pat.marker}`;
      }
      if (pat.trimTrailingDot && fullMatch.endsWith(".")) {
        return `${pat.marker}.`;
      }
      return pat.marker;
    });
    if (matched) {
      matchedRuleIds.push(pat.id);
      findings.push({ boundary, path, rule: `VALUE:${pat.id}`, source });
    }
  }

  return { value: current, redacted: findings.length > 0, findings, matchedRuleIds };
}

/** Safe single-pass percent decoder that tolerates malformed % sequences literally. */
function safePercentDecodeOnce(input: string): string {
  if (!HAS_PERCENT_RE.test(input)) return input;
  let out = "";
  let i = 0;
  while (i < input.length) {
    if (input.charCodeAt(i) === 37 /* % */ && i + 2 < input.length) {
      let j = i;
      const bytes: number[] = [];
      while (j + 2 < input.length && input.charCodeAt(j) === 37) {
        const hex = input.slice(j + 1, j + 3);
        if (!/^[0-9A-Fa-f]{2}$/.test(hex)) break;
        bytes.push(parseInt(hex, 16));
        j += 3;
      }
      if (bytes.length > 0) {
        try {
          out += new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array(bytes));
        } catch {
          for (const b of bytes) {
            out += b < 0x80 ? String.fromCharCode(b) : `%${b.toString(16).padStart(2, "0")}`;
          }
        }
        i = j;
        continue;
      }
    }
    out += input[i];
    i++;
  }
  return out;
}

function safePercentDecodeBounded(input: string, maxDepth: number): string {
  let current = input;
  const depth = Math.max(0, Math.min(2, maxDepth));
  for (let d = 0; d < depth; d++) {
    if (!HAS_PERCENT_RE.test(current)) break;
    const next = safePercentDecodeOnce(current);
    if (next === current) break;
    current = next;
  }
  return current;
}

/** Single-pass bounded JSON escape decoder for shadow detection only (never executes JSON.parse). */
function unescapeJsonShadow(input: string): string {
  if (!HAS_JSON_ESCAPE_RE.test(input)) return input;
  return input.replace(/\\(?:u([0-9A-Fa-f]{4})|(n|r|t|"|\/|\\))/g, (match, hex, simple) => {
    if (hex) return String.fromCharCode(parseInt(hex, 16));
    switch (simple) {
      case "n":
        return "\n";
      case "r":
        return "\r";
      case "t":
        return "\t";
      case '"':
        return '"';
      case "/":
        return "/";
      case "\\":
        return "\\";
      default:
        return match;
    }
  });
}

function stripZeroWidthShadow(input: string): string {
  if (!HAS_ZERO_WIDTH_RE.test(input)) return input;
  return input.replace(ZERO_WIDTH_RE, "");
}

function buildComposedShadow(input: string, maxPercentDepth: number): string {
  let s = stripZeroWidthShadow(input);
  s = safePercentDecodeBounded(s, maxPercentDepth);
  s = unescapeJsonShadow(s);
  s = stripZeroWidthShadow(s);
  return s;
}

function detectFirstSecretInShadow(
  shadow: string,
  boundary: RedactionBoundary,
  path: string,
): { ruleId: string; markerBase: string } | null {
  const direct = applyDirectPatterns(shadow, boundary, path, "value_encoded_shadow");
  if (direct.redacted && direct.matchedRuleIds.length > 0) {
    const id = direct.matchedRuleIds[0];
    const markerBase =
      id === "GOOGLE_OAUTH_ACCESS_TOKEN"
        ? "GOOGLE_ACCESS_TOKEN"
        : id === "GOOGLE_OAUTH_REFRESH_TOKEN"
          ? "GOOGLE_REFRESH_TOKEN"
          : id === "GOOGLE_OAUTH_CLIENT_SECRET"
            ? "GOOGLE_CLIENT_SECRET"
            : id;
    return { ruleId: id, markerBase };
  }
  if (shadow.includes("://") || shadow.includes("?") || shadow.includes("#")) {
    const urlCheck = redactEmbeddedUrlsInText(shadow, boundary, path, 0);
    if (urlCheck.redacted) {
      return { ruleId: "URL_SECRET", markerBase: "URL_SECRET" };
    }
  }
  return null;
}

function looksLikeNestedUrl(candidate: string): boolean {
  if (/^[a-z][a-z0-9+.-]{1,15}:\/\//i.test(candidate)) return true;
  if (/^(?:\.\.?\/|\/|\?)/.test(candidate) && (candidate.includes("?") || candidate.includes("#"))) return true;
  return false;
}

function sanitizeParamSegmentList(
  rawSegment: string,
  paramMarker: string,
  boundary: RedactionBoundary,
  path: string,
  nestedDepth: number,
  maxNestedDecodeDepth: number,
): { value: string; redacted: boolean; findings: RedactionFinding[] } {
  if (!rawSegment) return { value: rawSegment, redacted: false, findings: [] };

  const findings: RedactionFinding[] = [];
  let changed = false;

  const parts = rawSegment.split(/([&;])/);
  for (let i = 0; i < parts.length; i += 2) {
    const pair = parts[i];
    if (!pair) continue;

    const eqIdx = pair.indexOf("=");
    if (eqIdx === -1) {
      const direct = applyDirectPatterns(pair, boundary, path, "value_url");
      if (direct.redacted) {
        parts[i] = direct.value;
        changed = true;
        findings.push(...direct.findings);
      } else {
        const shadow = buildComposedShadow(pair, maxNestedDecodeDepth);
        if (shadow !== pair) {
          const hit = detectFirstSecretInShadow(shadow, boundary, path);
          if (hit) {
            parts[i] = `[REDACTED:${hit.markerBase}:ENCODED]`;
            changed = true;
            findings.push({ boundary, path, rule: `VALUE:${hit.ruleId}:ENCODED`, source: "value_encoded_shadow" });
          }
        }
      }
      continue;
    }

    const rawKey = pair.slice(0, eqIdx);
    const rawVal = pair.slice(eqIdx + 1);
    const decodedKey = safePercentDecodeOnce(rawKey);
    const keyCls = classifyUrlParamKey(decodedKey);

    if (keyCls.sensitive) {
      if (!EXACT_REDACTION_MARKER_RE.test(rawVal)) {
        parts[i] = `${rawKey}=${paramMarker}`;
        changed = true;
        findings.push({ boundary, path, rule: `VALUE:URL_PARAM:${keyCls.normalized}`, source: "value_url" });
      }
      continue;
    }

    if (EXACT_REDACTION_MARKER_RE.test(rawVal)) {
      continue;
    }

    // SR-03: Inspect unencoded nested absolute/relative URLs inside benign params (next=, redirect_uri=, return_url=).
    if (nestedDepth < maxNestedDecodeDepth && looksLikeNestedUrl(rawVal)) {
      const nestedRaw = redactUrlInternal(
        rawVal,
        {
          maxNestedDecodeDepth,
          redactFragments: true,
          allowRelative: true,
          failClosedOnMalformed: false,
          boundary,
          path,
        },
        nestedDepth + 1,
      );
      if (nestedRaw.redacted) {
        parts[i] = `${rawKey}=${nestedRaw.value}`;
        changed = true;
        findings.push(...nestedRaw.findings);
        continue;
      }
    }

    // Direct secret patterns on raw value.
    const directVal = applyDirectPatterns(rawVal, boundary, path, "value_url");
    if (directVal.redacted) {
      parts[i] = `${rawKey}=${directVal.value}`;
      changed = true;
      findings.push(...directVal.findings);
      continue;
    }

    // Percent-encoded nested URLs (bounded depth 1 and 2).
    if (nestedDepth < maxNestedDecodeDepth && HAS_PERCENT_RE.test(rawVal)) {
      const decodedOnce = safePercentDecodeOnce(rawVal);
      if (decodedOnce !== rawVal && looksLikeNestedUrl(decodedOnce)) {
        const nestedRes = redactUrlInternal(
          decodedOnce,
          {
            maxNestedDecodeDepth,
            redactFragments: true,
            allowRelative: true,
            failClosedOnMalformed: false,
            boundary,
            path,
          },
          nestedDepth + 1,
        );
        if (nestedRes.redacted) {
          parts[i] = `${rawKey}=${encodeURIComponent(nestedRes.value)}`;
          changed = true;
          findings.push(...nestedRes.findings);
          continue;
        }
      }

      if (nestedDepth + 1 < maxNestedDecodeDepth && HAS_PERCENT_RE.test(decodedOnce)) {
        const decodedTwice = safePercentDecodeOnce(decodedOnce);
        if (decodedTwice !== decodedOnce) {
          if (looksLikeNestedUrl(decodedTwice)) {
            const nestedRes = redactUrlInternal(
              decodedTwice,
              {
                maxNestedDecodeDepth,
                redactFragments: true,
                allowRelative: true,
                failClosedOnMalformed: false,
                boundary,
                path,
              },
              nestedDepth + 2,
            );
            if (nestedRes.redacted) {
              parts[i] = `${rawKey}=[REDACTED:URL_NESTED_SECRET]`;
              changed = true;
              findings.push({ boundary, path, rule: "VALUE:URL_NESTED_SECRET", source: "value_encoded_shadow" });
              continue;
            }
          }
          const hit = detectFirstSecretInShadow(decodedTwice, boundary, path);
          if (hit) {
            parts[i] = `${rawKey}=[REDACTED:${hit.markerBase}:ENCODED]`;
            changed = true;
            findings.push({ boundary, path, rule: `VALUE:${hit.ruleId}:ENCODED`, source: "value_encoded_shadow" });
            continue;
          }
        }
      }
    }

    // General shadow scan on benign-keyed param value.
    const shadowVal = buildComposedShadow(rawVal, Math.max(0, maxNestedDecodeDepth - nestedDepth));
    if (shadowVal !== rawVal) {
      const hit = detectFirstSecretInShadow(shadowVal, boundary, path);
      if (hit) {
        parts[i] = `${rawKey}=[REDACTED:${hit.markerBase}:ENCODED]`;
        changed = true;
        findings.push({ boundary, path, rule: `VALUE:${hit.ruleId}:ENCODED`, source: "value_encoded_shadow" });
      }
    }
  }

  return { value: changed ? parts.join("") : rawSegment, redacted: changed, findings };
}

function sanitizeFragment(
  rawFragment: string,
  boundary: RedactionBoundary,
  path: string,
  nestedDepth: number,
  maxNestedDecodeDepth: number,
): { value: string; redacted: boolean; findings: RedactionFinding[] } {
  if (!rawFragment) return { value: rawFragment, redacted: false, findings: [] };

  const findings: RedactionFinding[] = [];
  let changed = false;

  // Sub-shape A: SPA hash route with query segment (e.g. #/callback?code=...&state=...)
  const qIdx = rawFragment.indexOf("?");
  if (qIdx !== -1) {
    const hashPath = rawFragment.slice(0, qIdx);
    const hashQuery = rawFragment.slice(qIdx + 1);

    const pathDirect = applyDirectPatterns(hashPath, boundary, path, "value_url");
    let nextPath = pathDirect.value;
    if (pathDirect.redacted) {
      changed = true;
      findings.push(...pathDirect.findings);
    } else {
      const pathShadow = buildComposedShadow(hashPath, maxNestedDecodeDepth);
      if (pathShadow !== hashPath) {
        const hit = detectFirstSecretInShadow(pathShadow, boundary, path);
        if (hit) {
          nextPath = `[REDACTED:${hit.markerBase}:ENCODED]`;
          changed = true;
          findings.push({ boundary, path, rule: `VALUE:${hit.ruleId}:ENCODED`, source: "value_encoded_shadow" });
        }
      }
    }

    const qRes = sanitizeParamSegmentList(
      hashQuery,
      "[REDACTED:URL_FRAGMENT_PARAM]",
      boundary,
      path,
      nestedDepth,
      maxNestedDecodeDepth,
    );
    if (qRes.redacted) {
      changed = true;
      findings.push(...qRes.findings);
    }

    return { value: changed ? `${nextPath}?${qRes.value}` : rawFragment, redacted: changed, findings };
  }

  // Sub-shape B: Key-value fragment (e.g. #access_token=ya29...&state=xyz)
  if (rawFragment.includes("=")) {
    return sanitizeParamSegmentList(
      rawFragment,
      "[REDACTED:URL_FRAGMENT_PARAM]",
      boundary,
      path,
      nestedDepth,
      maxNestedDecodeDepth,
    );
  }

  // Sub-shape C: Raw or encoded token fragment (e.g. #ya29..., #eyJ...); benign #pricing stays untouched.
  const direct = applyDirectPatterns(rawFragment, boundary, path, "value_url");
  if (direct.redacted) {
    return { value: direct.value, redacted: true, findings: direct.findings };
  }

  const shadow = buildComposedShadow(rawFragment, maxNestedDecodeDepth);
  if (shadow !== rawFragment) {
    const hit = detectFirstSecretInShadow(shadow, boundary, path);
    if (hit) {
      return {
        value: `[REDACTED:${hit.markerBase}:ENCODED]`,
        redacted: true,
        findings: [{ boundary, path, rule: `VALUE:${hit.ruleId}:ENCODED`, source: "value_encoded_shadow" }],
      };
    }
  }

  return { value: rawFragment, redacted: false, findings: [] };
}

function scrubUserinfoInAuthority(
  basePart: string,
  boundary: RedactionBoundary,
  path: string,
): { value: string; redacted: boolean; findings: RedactionFinding[] } {
  const schemeSep = basePart.indexOf("://");
  if (schemeSep === -1) return { value: basePart, redacted: false, findings: [] };

  const authStart = schemeSep + 3;
  let authEnd = basePart.indexOf("/", authStart);
  if (authEnd === -1) authEnd = basePart.length;

  const authority = basePart.slice(authStart, authEnd);
  const atIdx = authority.lastIndexOf("@");
  if (atIdx === -1) return { value: basePart, redacted: false, findings: [] };

  const userinfo = authority.slice(0, atIdx);
  if (userinfo === "[REDACTED:URL_CREDENTIALS]") {
    return { value: basePart, redacted: false, findings: [] };
  }

  const sanitized = `${basePart.slice(0, authStart)}[REDACTED:URL_CREDENTIALS]${authority.slice(atIdx)}${basePart.slice(authEnd)}`;
  return {
    value: sanitized,
    redacted: true,
    findings: [{ boundary, path, rule: "VALUE:URL_CREDENTIALS", source: "value_url" }],
  };
}

/** SR-05: Bounded shadow inspection for URL path/base component (preserves benign URLs byte-for-byte). */
function sanitizeEncodedUrlBase(
  basePart: string,
  boundary: RedactionBoundary,
  path: string,
  remainingDecodeDepth: number,
): { value: string; redacted: boolean; findings: RedactionFinding[] } {
  if (remainingDecodeDepth <= 0) return { value: basePart, redacted: false, findings: [] };
  if (!HAS_PERCENT_RE.test(basePart) && !HAS_ZERO_WIDTH_RE.test(basePart)) {
    return { value: basePart, redacted: false, findings: [] };
  }

  const shadow = buildComposedShadow(basePart, remainingDecodeDepth);
  if (shadow === basePart) return { value: basePart, redacted: false, findings: [] };

  const hit = detectFirstSecretInShadow(shadow, boundary, path);
  if (!hit) return { value: basePart, redacted: false, findings: [] };

  // Preserve scheme + origin when cleanly isolatable; redact the encoded path component.
  const schemeSep = basePart.indexOf("://");
  if (schemeSep !== -1) {
    const slashAfterHost = basePart.indexOf("/", schemeSep + 3);
    if (slashAfterHost !== -1) {
      const origin = basePart.slice(0, slashAfterHost);
      const originShadow = buildComposedShadow(origin, remainingDecodeDepth);
      if (!detectFirstSecretInShadow(originShadow, boundary, path)) {
        return {
          value: `${origin}/[REDACTED:${hit.markerBase}:ENCODED]`,
          redacted: true,
          findings: [{ boundary, path, rule: `VALUE:${hit.ruleId}:ENCODED`, source: "value_encoded_shadow" }],
        };
      }
    }
  }

  return {
    value: `[REDACTED:${hit.markerBase}:ENCODED]`,
    redacted: true,
    findings: [{ boundary, path, rule: `VALUE:${hit.ruleId}:ENCODED`, source: "value_encoded_shadow" }],
  };
}

function sanitizeUrlComponents(
  rawUrl: string,
  redactFragments: boolean,
  boundary: RedactionBoundary,
  path: string,
  nestedDepth: number,
  maxNestedDecodeDepth: number,
): { value: string; redacted: boolean; findings: RedactionFinding[] } {
  const findings: RedactionFinding[] = [];
  let changed = false;

  const hashIdx = rawUrl.indexOf("#");
  const escapedHash = hashIdx > 0 && rawUrl[hashIdx - 1] === "\\";
  const beforeHash = hashIdx === -1 ? rawUrl : rawUrl.slice(0, escapedHash ? hashIdx - 1 : hashIdx);
  const rawFragment = hashIdx === -1 ? null : rawUrl.slice(hashIdx + 1);

  const qIdx = beforeHash.indexOf("?");
  const basePart = qIdx === -1 ? beforeHash : beforeHash.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? null : beforeHash.slice(qIdx + 1);

  const userinfoRes = scrubUserinfoInAuthority(basePart, boundary, path);
  let nextBase = userinfoRes.value;
  if (userinfoRes.redacted) {
    changed = true;
    findings.push(...userinfoRes.findings);
  }

  const baseDirect = applyDirectPatterns(nextBase, boundary, path, "value_url");
  if (baseDirect.redacted) {
    nextBase = baseDirect.value;
    changed = true;
    findings.push(...baseDirect.findings);
  }

  // SR-05: Encoded path shadow check (catches %3Fcode%3D... or zero-width tokens in path).
  const baseShadowRes = sanitizeEncodedUrlBase(
    nextBase,
    boundary,
    path,
    Math.max(0, maxNestedDecodeDepth - nestedDepth),
  );
  if (baseShadowRes.redacted) {
    nextBase = baseShadowRes.value;
    changed = true;
    findings.push(...baseShadowRes.findings);
  }

  let nextQuery = rawQuery;
  if (rawQuery !== null) {
    const qRes = sanitizeParamSegmentList(
      rawQuery,
      "[REDACTED:URL_PARAM]",
      boundary,
      path,
      nestedDepth,
      maxNestedDecodeDepth,
    );
    if (qRes.redacted) {
      nextQuery = qRes.value;
      changed = true;
      findings.push(...qRes.findings);
    }
  }

  let nextFragment = rawFragment;
  if (rawFragment !== null && redactFragments) {
    const fRes = sanitizeFragment(rawFragment, boundary, path, nestedDepth, maxNestedDecodeDepth);
    if (fRes.redacted) {
      nextFragment = fRes.value;
      changed = true;
      findings.push(...fRes.findings);
    }
  }

  if (!changed) return { value: rawUrl, redacted: false, findings: [] };

  let rebuilt = nextBase;
  if (nextQuery !== null) rebuilt += `?${nextQuery}`;
  if (nextFragment !== null) rebuilt += `${escapedHash ? "\\#" : "#"}${nextFragment}`;
  return { value: rebuilt, redacted: true, findings };
}

function isMalformedAuthorityUninspectable(rawUrl: string): boolean {
  if (CONTROL_CHARS_RE.test(rawUrl)) return true;
  const schemeSep = rawUrl.indexOf("://");
  if (schemeSep === -1) {
    // Non-scheme, non-relative string passed to redactUrl: unreliable authority.
    return !/^(?:\.\.?\/|\/|\?)/.test(rawUrl.trim());
  }
  const rest = rawUrl.slice(schemeSep + 3);
  let authEnd = rest.length;
  for (const sep of ["/", "?", "#"]) {
    const idx = rest.indexOf(sep);
    if (idx !== -1 && idx < authEnd) authEnd = idx;
  }
  const authority = rest.slice(0, authEnd);
  if (!authority || /\s/.test(authority)) return true;
  // Unclosed IPv6 bracket in authority.
  if (authority.includes("[") && !authority.includes("]")) return true;
  return false;
}

function redactUrlInternal(
  rawUrl: string,
  options: UrlRedactionOptions | undefined,
  nestedDepth: number,
): UrlRedactionResult {
  const boundary = options?.boundary ?? "oauth_diagnostic";
  const path = options?.path ?? "$";
  const maxNestedDecodeDepth = Math.max(0, Math.min(2, options?.maxNestedDecodeDepth ?? 2));
  const redactFragments = options?.redactFragments ?? true;
  const allowRelative = options?.allowRelative ?? true;
  const failClosedOnMalformed =
    options?.failClosedOnMalformed ?? SENSITIVE_DIAGNOSTIC_BOUNDARIES.has(boundary);

  try {
    if (typeof rawUrl !== "string" || CONTROL_CHARS_RE.test(rawUrl)) {
      return {
        value: "[REDACTED:MALFORMED_URL]",
        redacted: true,
        mode: "failed_closed",
        findings: [{ boundary, path, rule: "VALUE:MALFORMED_URL", source: "error" }],
      };
    }

    const trimmed = rawUrl.trim();
    const isRelativeCandidate =
      allowRelative &&
      (trimmed.startsWith("/") || trimmed.startsWith("./") || trimmed.startsWith("../") || trimmed.startsWith("?")) &&
      !trimmed.startsWith("//");

    let mode: "absolute" | "relative" | "malformed_fallback" = "absolute";

    if (isRelativeCandidate) {
      try {
        new URL(trimmed, RELATIVE_SENTINEL_ORIGIN);
        mode = "relative";
      } catch {
        mode = "malformed_fallback";
      }
    } else if (/^[a-z][a-z0-9+.-]{1,15}:\/\//i.test(trimmed)) {
      try {
        new URL(trimmed);
        mode = "absolute";
      } catch {
        mode = "malformed_fallback";
      }
    } else {
      mode = "malformed_fallback";
    }

    // SR-08: Fail closed on malformed URLs for sensitive boundaries or whenever authority cannot be reliably inspected.
    if (mode === "malformed_fallback" && (failClosedOnMalformed || isMalformedAuthorityUninspectable(rawUrl))) {
      return {
        value: "[REDACTED:MALFORMED_URL]",
        redacted: true,
        mode: "failed_closed",
        findings: [{ boundary, path, rule: "VALUE:MALFORMED_URL", source: "error" }],
      };
    }

    const res = sanitizeUrlComponents(
      rawUrl,
      redactFragments,
      boundary,
      path,
      nestedDepth,
      maxNestedDecodeDepth,
    );

    if (res.value.includes(RELATIVE_SENTINEL_ORIGIN)) {
      return {
        value: "[REDACTED:MALFORMED_URL]",
        redacted: true,
        mode: "failed_closed",
        findings: [{ boundary, path, rule: "VALUE:MALFORMED_URL", source: "error" }],
      };
    }

    return {
      value: res.value,
      redacted: res.redacted,
      mode,
      findings: res.findings,
    };
  } catch {
    return {
      value: "[REDACTED:MALFORMED_URL]",
      redacted: true,
      mode: "failed_closed",
      findings: [{ boundary, path, rule: "VALUE:MALFORMED_URL", source: "error" }],
    };
  }
}

export function redactUrl(rawUrl: string, options?: UrlRedactionOptions): UrlRedactionResult {
  return redactUrlInternal(rawUrl, options, 0);
}

/**
 * SR-06 & SR-08: Trim only genuinely unmatched trailing punctuation.
 * Preserves balanced parentheses in URLs (e.g. Wikipedia `Foo_(bar)?code=...`) and avoids
 * detaching `!` from query/fragment secret values (e.g. `?code=sec1!`).
 */
function splitTrailingUrlPunctuation(candidate: string): { url: string; trailing: string } {
  let end = candidate.length;
  while (end > 0) {
    const ch = candidate[end - 1];
    if (ch === ")") {
      let open = 0;
      let close = 0;
      for (let i = 0; i < end; i++) {
        if (candidate[i] === "(") open++;
        else if (candidate[i] === ")") close++;
      }
      if (close > open) {
        end--;
        continue;
      }
      break;
    }
    if (ch === "." || ch === "," || ch === ";" || ch === ":") {
      end--;
      continue;
    }
    if (ch === "!" || ch === "?") {
      const prefix = candidate.slice(0, end - 1);
      // Keep `!` inside query/fragment values so secret suffixes are redacted instead of leaked.
      if (ch === "!" && (prefix.includes("?") || prefix.includes("#")) && prefix.includes("=")) {
        break;
      }
      end--;
      continue;
    }
    break;
  }
  return { url: candidate.slice(0, end), trailing: candidate.slice(end) };
}

function redactEmbeddedUrlsInText(
  input: string,
  boundary: RedactionBoundary,
  path: string,
  maxNestedDecodeDepth: number,
): { value: string; redacted: boolean; findings: RedactionFinding[] } {
  const findings: RedactionFinding[] = [];
  let changed = false;
  let current = input;

  if (current.includes("://")) {
    EMBEDDED_ABS_URL_RE.lastIndex = 0;
    current = current.replace(EMBEDDED_ABS_URL_RE, (match) => {
      const { url, trailing } = splitTrailingUrlPunctuation(match);
      const res = redactUrlInternal(
        url,
        {
          maxNestedDecodeDepth,
          redactFragments: true,
          allowRelative: false,
          failClosedOnMalformed: false,
          boundary,
          path,
        },
        0,
      );
      if (res.redacted) {
        changed = true;
        findings.push(...res.findings);
        return `${res.value}${trailing}`;
      }
      return match;
    });
  }

  if (current.includes("/") && (current.includes("?") || current.includes("#"))) {
    EMBEDDED_REL_URL_RE.lastIndex = 0;
    current = current.replace(EMBEDDED_REL_URL_RE, (full, prefix: string, candidate: string) => {
      if (candidate.startsWith("//")) return full;
      const { url, trailing } = splitTrailingUrlPunctuation(candidate);
      const res = redactUrlInternal(
        url,
        {
          maxNestedDecodeDepth,
          redactFragments: true,
          allowRelative: true,
          failClosedOnMalformed: false,
          boundary,
          path,
        },
        0,
      );
      if (res.redacted) {
        changed = true;
        findings.push(...res.findings);
        return `${prefix}${res.value}${trailing}`;
      }
      return full;
    });
  }

  return { value: changed ? current : input, redacted: changed, findings };
}

/**
 * SR-07: Safely cut an already-sanitized string to maxBytes without splitting a `[REDACTED:...]`
 * marker or leaving an incomplete partial secret prefix exposed at the boundary.
 */
function cutSanitizedStringAtBoundary(sanitized: string, maxBytes: number): string {
  let cut = truncateUtf8ByBytes(sanitized, maxBytes);

  // Never leave a split `[REDACTED:...` marker at the end.
  const lastMarkerStart = cut.lastIndexOf(REDACTION_MARKER_PREFIX);
  if (lastMarkerStart !== -1 && cut.indexOf("]", lastMarkerStart) === -1) {
    cut = cut.slice(0, lastMarkerStart);
  }

  // Fail closed on any partial/incomplete secret prefix straddling the boundary.
  const tailScanStart = Math.max(0, cut.length - 512);
  const tail = cut.slice(tailScanStart);
  const partialMatch = PARTIAL_SECRET_TAIL_RE.exec(tail);
  if (partialMatch && partialMatch.index !== undefined) {
    cut = cut.slice(0, tailScanStart + partialMatch.index);
  }

  return cut;
}

function redactStringInternal(
  input: string,
  boundary: RedactionBoundary,
  path: string,
  limits: ResolvedLimits,
  encodedDetection: EncodedDetectionMode,
): RedactionResult<string> {
  try {
    const findings: RedactionFinding[] = [];
    let redacted = false;
    let truncatedOrFailedClosed = false;

    const totalBytes = utf8ByteLength(input);
    const exceedsLimit = totalBytes > limits.maxStringBytes;

    // SR-07: Scan with bounded overlap beyond maxStringBytes BEFORE truncating output.
    let working = exceedsLimit
      ? truncateUtf8ByBytes(input, limits.maxStringBytes + TRUNCATION_OVERLAP_BYTES)
      : input;

    if (exceedsLimit) {
      redacted = true;
      truncatedOrFailedClosed = true;
      findings.push({ boundary, path, rule: "LIMIT:MAX_STRING_BYTES", source: "limit" });
    }

    // Step 1: Embedded absolute & relative URLs.
    const urlRes = redactEmbeddedUrlsInText(working, boundary, path, limits.maxPercentDecodeDepth);
    if (urlRes.redacted) {
      working = urlRes.value;
      redacted = true;
      findings.push(...urlRes.findings);
    }

    // Step 2: Direct PEM + linear secret patterns.
    const directRes = applyDirectPatterns(working, boundary, path, "value_direct");
    if (directRes.redacted) {
      working = directRes.value;
      redacted = true;
      findings.push(...directRes.findings);
    }

    // Step 3: Encoded-secret detection via read-only shadow views (NEVER mutates benign text).
    if (encodedDetection === "detect_and_redact") {
      const hasZw = HAS_ZERO_WIDTH_RE.test(working);
      const hasJson = HAS_JSON_ESCAPE_RE.test(working);
      const hasPct = HAS_PERCENT_RE.test(working);

      if (hasZw || hasJson || hasPct) {
        const shadows: string[] = [];
        if (hasZw) shadows.push(stripZeroWidthShadow(working));
        if (hasJson) shadows.push(unescapeJsonShadow(working));
        if (hasPct) {
          const p1 = safePercentDecodeOnce(working);
          shadows.push(p1);
          if (limits.maxPercentDecodeDepth >= 2 && HAS_PERCENT_RE.test(p1)) {
            shadows.push(safePercentDecodeOnce(p1));
          }
        }
        const featureCount = (hasZw ? 1 : 0) + (hasJson ? 1 : 0) + (hasPct ? 1 : 0);
        if (featureCount >= 2) {
          shadows.push(buildComposedShadow(working, limits.maxPercentDecodeDepth));
        }

        let shadowHit: { ruleId: string; markerBase: string } | null = null;
        for (const sh of shadows) {
          if (sh === working) continue;
          const hit = detectFirstSecretInShadow(sh, boundary, path);
          if (hit) {
            shadowHit = hit;
            break;
          }
        }

        if (shadowHit) {
          redacted = true;
          const segments = working.split(/([ \t\r\n\f\v"'`<>()[\]{},;]+)/);
          let localizedAny = false;
          for (let i = 0; i < segments.length; i += 2) {
            const tok = segments[i];
            if (!tok || tok.includes(REDACTION_MARKER_PREFIX)) continue;
            const tokShadow = buildComposedShadow(tok, limits.maxPercentDecodeDepth);
            if (tokShadow === tok) continue;
            const tokHit = detectFirstSecretInShadow(tokShadow, boundary, path);
            if (tokHit) {
              segments[i] = `[REDACTED:${tokHit.markerBase}:ENCODED]`;
              localizedAny = true;
              findings.push({
                boundary,
                path,
                rule: `VALUE:${tokHit.ruleId}:ENCODED`,
                source: "value_encoded_shadow",
              });
            }
          }

          if (localizedAny) {
            const candidate = segments.join("");
            const residual = detectFirstSecretInShadow(
              buildComposedShadow(candidate, limits.maxPercentDecodeDepth),
              boundary,
              path,
            );
            if (!residual) {
              working = candidate;
            } else {
              working = `[REDACTED:${shadowHit.markerBase}:ENCODED_FIELD]`;
              findings.push({
                boundary,
                path,
                rule: `VALUE:${shadowHit.ruleId}:ENCODED_FIELD`,
                source: "value_encoded_shadow",
              });
            }
          } else {
            working = `[REDACTED:${shadowHit.markerBase}:ENCODED_FIELD]`;
            findings.push({
              boundary,
              path,
              rule: `VALUE:${shadowHit.ruleId}:ENCODED_FIELD`,
              source: "value_encoded_shadow",
            });
          }
        }
      }
    }

    if (exceedsLimit) {
      working = `${cutSanitizedStringAtBoundary(working, limits.maxStringBytes)}...[REDACTED:STRING_TRUNCATED:${totalBytes}B]`;
    }

    return {
      value: redacted ? working : input,
      redacted,
      findings,
      truncatedOrFailedClosed,
    };
  } catch {
    return {
      value: "[REDACTED:SANITIZATION_ERROR]",
      redacted: true,
      findings: [{ boundary, path, rule: "ERROR:SANITIZATION_ERROR", source: "error" }],
      truncatedOrFailedClosed: true,
    };
  }
}

export function redactString(input: string, options: RedactionOptions): RedactionResult<string> {
  const boundary = options?.boundary ?? "mcp_response";
  try {
    if (typeof input !== "string") {
      return {
        value: "[REDACTED:SANITIZATION_ERROR]",
        redacted: true,
        findings: [{ boundary, path: "$", rule: "ERROR:INVALID_STRING_INPUT", source: "error" }],
        truncatedOrFailedClosed: true,
      };
    }
    const limits = resolveLimits(options.limits);
    const encodedDetection = options.encodedDetection ?? "detect_and_redact";
    return redactStringInternal(input, boundary, "$", limits, encodedDetection);
  } catch {
    return {
      value: "[REDACTED:SANITIZATION_ERROR]",
      redacted: true,
      findings: [{ boundary, path: "$", rule: "ERROR:SANITIZATION_ERROR", source: "error" }],
      truncatedOrFailedClosed: true,
    };
  }
}

/**
 * SR-01: Single-read, descriptor-verified SecretRefEnvelope extractor.
 * Rejects accessors, non-enumerable properties, symbol keys, non-plain prototypes, and smuggled secrets.
 */
function extractValidatedSecretRef(value: unknown): SecretRefEnvelope | null {
  try {
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) return null;

    // Reflect.ownKeys catches non-enumerable and symbol properties as well.
    const ownKeys = Reflect.ownKeys(value);
    if (ownKeys.length !== 3) return null;
    for (const k of ownKeys) {
      if (k !== "__secretRef" && k !== "ref" && k !== "kind") return null;
    }

    const dFlag = Object.getOwnPropertyDescriptor(value, "__secretRef");
    const dRef = Object.getOwnPropertyDescriptor(value, "ref");
    const dKind = Object.getOwnPropertyDescriptor(value, "kind");
    if (!dFlag || !dRef || !dKind) return null;

    // Strictly require enumerable plain data properties (never invoke getters/accessors).
    for (const d of [dFlag, dRef, dKind]) {
      if (!d.enumerable || "get" in d || "set" in d || !("value" in d)) return null;
    }

    if (dFlag.value !== true) return null;
    if (typeof dRef.value !== "string" || !SAFE_SECRET_REF_URI.test(dRef.value)) return null;
    if (typeof dKind.value !== "string" || !SAFE_SECRET_REF_KIND.test(dKind.value)) return null;

    const refStr = dRef.value;
    const kindStr = dKind.value;

    // Ensure ref does not smuggle direct or encoded secrets.
    if (applyDirectPatterns(refStr, "changelog", "$", "value_direct").redacted) return null;
    const shadow = buildComposedShadow(refStr, 2);
    if (shadow !== refStr && detectFirstSecretInShadow(shadow, "changelog", "$")) return null;

    const snapshot: Record<string, unknown> = {};
    defineSafeProp(snapshot, "__secretRef", true);
    defineSafeProp(snapshot, "ref", refStr);
    defineSafeProp(snapshot, "kind", kindStr);
    return snapshot as unknown as SecretRefEnvelope;
  } catch {
    return null;
  }
}

export function isSecretRefEnvelope(value: unknown): value is SecretRefEnvelope {
  return extractValidatedSecretRef(value) !== null;
}

export function containsRedactionMarker(value: unknown, maxDepth = 16): boolean {
  const seen = new WeakSet<object>();
  function visit(v: unknown, depth: number): boolean {
    if (typeof v === "string") return v.includes(REDACTION_MARKER_PREFIX);
    if (!v || typeof v !== "object") return false;
    if (depth > maxDepth) return true;
    if (seen.has(v)) return false;
    seen.add(v);
    try {
      if (Array.isArray(v)) {
        // Handle sparse arrays without iterating full declared length.
        const indices = Object.keys(v);
        for (let i = 0; i < indices.length; i++) {
          if (visit((v as unknown as Record<string, unknown>)[indices[i]], depth + 1)) return true;
        }
        return false;
      }
      const keys = Object.keys(v);
      for (const k of keys) {
        if (visit((v as Record<string, unknown>)[k], depth + 1)) return true;
      }
      return false;
    } catch {
      return true;
    }
  }
  return visit(value, 0);
}

function defineSafeProp(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

/** SR-09: Detects both same-realm and cross-realm native Error instances without relying on toStringTag. */
function isNativeOrRealmError(obj: object): boolean {
  try {
    return obj instanceof Error || types.isNativeError(obj);
  } catch {
    return false;
  }
}

type PropSnapshotEntry =
  | { readonly key: string; readonly ok: true; readonly value: unknown }
  | { readonly key: string; readonly ok: false };

export function redactValue<T = unknown>(input: T, options: RedactionOptions): RedactionResult<unknown> {
  const boundary = options?.boundary ?? "mcp_response";
  try {
    const limits = resolveLimits(options.limits);

    // Sub-minimum serialized budget (< MIN_SERIALIZED_BYTES = 25): fail closed immediately without traversing input.
    if (limits.invalidSerializedBudget) {
      return {
        value: ROOT_OUTPUT_LIMIT_MARKER,
        redacted: true,
        findings: [{ boundary, path: "$", rule: "LIMIT:INVALID_SERIALIZED_BUDGET", source: "limit" }],
        truncatedOrFailedClosed: true,
      };
    }

    const keyPolicy = resolveKeyPolicy(options.keyPolicy);
    const encodedDetection = options.encodedDetection ?? "detect_and_redact";
    const preserveByteSizeMarkers = options.preserveByteSizeMarkers ?? boundary === "changelog";
    const preserveSecretRefs = options.preserveSecretRefs ?? true;

    const ancestors = new WeakSet<object>();
    const findings: RedactionFinding[] = [];
    let nodeCount = 0;
    let traversalBytes = 0;
    let serializedBytes = 0;
    let redacted = false;
    let truncatedOrFailedClosed = false;

    const chargeTraversal = (approxBytes: number): boolean => {
      traversalBytes += approxBytes;
      return traversalBytes <= limits.maxTraversalBytes;
    };

    /**
     * Exact pre-write byte reservation against both `effectiveBudget` (which reserves parent sentinel headroom)
     * and the global `limits.maxSerializedBytes` ceiling. Never commits bytes when the check fails.
     */
    const tryReserveSerialized = (bytes: number, effectiveBudget: number): boolean => {
      if (serializedBytes + bytes > effectiveBudget || serializedBytes + bytes > limits.maxSerializedBytes) {
        return false;
      }
      serializedBytes += bytes;
      return true;
    };

    const recordBudgetLimit = (path: string, rule: "LIMIT:MAX_SERIALIZED_BYTES" | "LIMIT:MAX_TRAVERSAL_BYTES" | "LIMIT:MAX_NODES"): void => {
      redacted = true;
      truncatedOrFailedClosed = true;
      findings.push({ boundary, path, rule, source: "limit" });
    };

    const visit = (val: unknown, path: string, depth: number, effectiveBudget: number): unknown => {
      if (!chargeTraversal(8)) {
        return BUDGET_EXCEEDED;
      }

      if (val === null) {
        return tryReserveSerialized(4, effectiveBudget) ? null : BUDGET_EXCEEDED;
      }

      if (val === undefined) {
        // In arrays JSON.stringify emits "null" (4 B); in objects the property is omitted (0 B).
        // Charging 4 B conservatively at leaf level guarantees strict <= maxSerializedBytes everywhere.
        return tryReserveSerialized(4, effectiveBudget) ? undefined : BUDGET_EXCEEDED;
      }

      const t = typeof val;
      if (t === "boolean") {
        return tryReserveSerialized(val ? 4 : 5, effectiveBudget) ? val : BUDGET_EXCEEDED;
      }

      if (t === "number") {
        const bytes = Number.isFinite(val as number) ? utf8ByteLength(String(val)) : 4;
        return tryReserveSerialized(bytes, effectiveBudget) ? val : BUDGET_EXCEEDED;
      }

      if (t === "bigint") {
        // BF-01-A: Convert BigInt deterministically to a JSON-safe decimal string and reserve exact UTF-8 JSON bytes.
        const decimalStr = (val as bigint).toString(10);
        if (!chargeTraversal(utf8ByteLength(decimalStr))) return BUDGET_EXCEEDED;
        return tryReserveSerialized(jsonStringByteLength(decimalStr), effectiveBudget)
          ? decimalStr
          : BUDGET_EXCEEDED;
      }

      if (t === "string") {
        const rawStr = val as string;
        if (!chargeTraversal(utf8ByteLength(rawStr))) return BUDGET_EXCEEDED;
        const sRes = redactStringInternal(rawStr, boundary, path, limits, encodedDetection);
        const exactBytes = jsonStringByteLength(sRes.value);
        if (!tryReserveSerialized(exactBytes, effectiveBudget)) return BUDGET_EXCEEDED;
        if (sRes.redacted) redacted = true;
        if (sRes.truncatedOrFailedClosed) truncatedOrFailedClosed = true;
        if (sRes.findings.length) findings.push(...sRes.findings);
        return sRes.value;
      }

      if (t === "function") {
        const marker = "[REDACTED:FUNCTION]";
        if (!tryReserveSerialized(jsonStringByteLength(marker), effectiveBudget)) return BUDGET_EXCEEDED;
        redacted = true;
        findings.push({ boundary, path, rule: "VALUE:FUNCTION", source: "error" });
        return marker;
      }

      if (t === "symbol") {
        const symRes = redactStringInternal(String(val), boundary, path, limits, encodedDetection);
        const exactBytes = jsonStringByteLength(symRes.value);
        if (!tryReserveSerialized(exactBytes, effectiveBudget)) return BUDGET_EXCEEDED;
        if (symRes.redacted) {
          redacted = true;
          findings.push(...symRes.findings);
        }
        return symRes.value;
      }

      const obj = val as object;

      // Binary payloads (Buffer, TypedArray, DataView, ArrayBuffer)
      try {
        if (Buffer.isBuffer(obj) || ArrayBuffer.isView(obj) || obj instanceof ArrayBuffer) {
          const byteLen = obj.byteLength;
          const marker = preserveByteSizeMarkers ? `<${byteLen} bytes>` : `[REDACTED:BINARY:${byteLen}B]`;
          if (!tryReserveSerialized(jsonStringByteLength(marker), effectiveBudget)) return BUDGET_EXCEEDED;
          redacted = true;
          findings.push({ boundary, path, rule: "VALUE:BINARY", source: "value_direct" });
          return marker;
        }
      } catch {
        const errMarker = "[REDACTED:SANITIZATION_ERROR]";
        if (!tryReserveSerialized(jsonStringByteLength(errMarker), effectiveBudget)) return BUDGET_EXCEEDED;
        redacted = true;
        truncatedOrFailedClosed = true;
        findings.push({ boundary, path, rule: "ERROR:OBJECT_INSPECTION", source: "error" });
        return errMarker;
      }

      if (depth > limits.maxDepth) {
        const marker = "[REDACTED:DEPTH_LIMIT]";
        if (!tryReserveSerialized(jsonStringByteLength(marker), effectiveBudget)) return BUDGET_EXCEEDED;
        redacted = true;
        truncatedOrFailedClosed = true;
        findings.push({ boundary, path, rule: "LIMIT:MAX_DEPTH", source: "limit" });
        return marker;
      }

      if (ancestors.has(obj)) {
        const marker = "[REDACTED:CIRCULAR]";
        if (!tryReserveSerialized(jsonStringByteLength(marker), effectiveBudget)) return BUDGET_EXCEEDED;
        redacted = true;
        findings.push({ boundary, path, rule: "LIMIT:CIRCULAR_REFERENCE", source: "limit" });
        return marker;
      }

      nodeCount++;
      if (nodeCount > limits.maxNodes) {
        const marker = "[REDACTED:NODE_LIMIT]";
        if (!tryReserveSerialized(jsonStringByteLength(marker), effectiveBudget)) return BUDGET_EXCEEDED;
        redacted = true;
        truncatedOrFailedClosed = true;
        findings.push({ boundary, path, rule: "LIMIT:MAX_NODES", source: "limit" });
        return marker;
      }

      ancestors.add(obj);
      try {
        if (obj instanceof Date) {
          const clone = new Date(obj.getTime());
          const dateBytes = Number.isNaN(clone.getTime()) ? 4 : 26;
          return tryReserveSerialized(dateBytes, effectiveBudget) ? clone : BUDGET_EXCEEDED;
        }

        if (obj instanceof URL) {
          const uRes = redactUrlInternal(
            obj.href,
            {
              maxNestedDecodeDepth: limits.maxPercentDecodeDepth,
              redactFragments: true,
              allowRelative: false,
              boundary,
              path,
            },
            0,
          );
          if (!tryReserveSerialized(jsonStringByteLength(uRes.value), effectiveBudget)) return BUDGET_EXCEEDED;
          if (uRes.redacted) {
            redacted = true;
            findings.push(...uRes.findings);
          }
          return uRes.value;
        }

        if (isNativeOrRealmError(obj)) {
          const errRes = redactError(obj, { boundary });
          const nameRead = safeReadProp(obj, "name");
          const safeName =
            nameRead.ok && typeof nameRead.value === "string" && SAFE_IDENTIFIER_RE.test(nameRead.value)
              ? nameRead.value
              : "Error";
          const outErr: Record<string, unknown> = {};
          defineSafeProp(outErr, "name", safeName);
          defineSafeProp(outErr, "message", errRes.message);
          const errBytes = measureSerializedJsonUtf8Bytes(outErr) ?? 64;
          if (!tryReserveSerialized(errBytes, effectiveBudget)) return BUDGET_EXCEEDED;
          if (errRes.redacted) redacted = true;
          if (errRes.failedClosed) truncatedOrFailedClosed = true;
          if (errRes.findings.length) findings.push(...errRes.findings);
          return outErr;
        }

        if (obj instanceof RegExp) {
          const rStr = obj.toString();
          const rRes = redactStringInternal(rStr, boundary, path, limits, encodedDetection);
          if (rRes.redacted) {
            if (!tryReserveSerialized(jsonStringByteLength(rRes.value), effectiveBudget)) return BUDGET_EXCEEDED;
            redacted = true;
            findings.push(...rRes.findings);
            return rRes.value;
          }
          return tryReserveSerialized(2, effectiveBudget) ? new RegExp(obj.source, obj.flags) : BUDGET_EXCEEDED;
        }

        if (obj instanceof Map) {
          if (!tryReserveSerialized(2, effectiveBudget)) return BUDGET_EXCEEDED;
          const outMap = new Map<unknown, unknown>();
          let idx = 0;
          for (const [k, v] of obj.entries()) {
            if (idx >= limits.maxNodes) {
              outMap.set("__truncated", "[REDACTED:NODE_LIMIT]");
              recordBudgetLimit(path, "LIMIT:MAX_NODES");
              break;
            }
            if (traversalBytes >= limits.maxTraversalBytes) {
              outMap.set("__truncated", ROOT_OUTPUT_LIMIT_MARKER);
              recordBudgetLimit(path, "LIMIT:MAX_TRAVERSAL_BYTES");
              break;
            }
            const entryPath = `${path}[map:${idx++}]`;
            const keyStr = typeof k === "string" ? k : null;
            const safeKey = visit(k, `${entryPath}.key`, depth + 1, effectiveBudget);
            if (safeKey === BUDGET_EXCEEDED) {
              outMap.set("__truncated", ROOT_OUTPUT_LIMIT_MARKER);
              recordBudgetLimit(path, "LIMIT:MAX_SERIALIZED_BYTES");
              break;
            }
            if (keyStr !== null) {
              const cls = classifyKey(keyStr, keyPolicy);
              if (cls.sensitive) {
                const marker = `[REDACTED:KEY:${cls.matchedRule}]`;
                redacted = true;
                findings.push({ boundary, path: `${entryPath}.value`, rule: `KEY:${cls.matchedRule}`, source: "key" });
                outMap.set(safeKey, marker);
                continue;
              }
            }
            const safeVal = visit(v, `${entryPath}.value`, depth + 1, effectiveBudget);
            if (safeVal === BUDGET_EXCEEDED) {
              outMap.set("__truncated", ROOT_OUTPUT_LIMIT_MARKER);
              recordBudgetLimit(path, "LIMIT:MAX_SERIALIZED_BYTES");
              break;
            }
            outMap.set(safeKey, safeVal);
          }
          return outMap;
        }

        if (obj instanceof Set) {
          if (!tryReserveSerialized(2, effectiveBudget)) return BUDGET_EXCEEDED;
          const outSet = new Set<unknown>();
          let idx = 0;
          for (const item of obj.values()) {
            if (idx >= limits.maxNodes) {
              outSet.add("[REDACTED:NODE_LIMIT]");
              recordBudgetLimit(path, "LIMIT:MAX_NODES");
              break;
            }
            if (traversalBytes >= limits.maxTraversalBytes) {
              outSet.add(ROOT_OUTPUT_LIMIT_MARKER);
              recordBudgetLimit(path, "LIMIT:MAX_TRAVERSAL_BYTES");
              break;
            }
            const safeItem = visit(item, `${path}[set:${idx++}]`, depth + 1, effectiveBudget);
            if (safeItem === BUDGET_EXCEEDED) {
              outSet.add(ROOT_OUTPUT_LIMIT_MARKER);
              recordBudgetLimit(path, "LIMIT:MAX_SERIALIZED_BYTES");
              break;
            }
            outSet.add(safeItem);
          }
          return outSet;
        }

        // SR-04: Strict pre-write serialized budget, sparse-array compaction, single sentinel per array.
        if (Array.isArray(obj)) {
          const arrOpenSavedBytes = serializedBytes;
          if (!tryReserveSerialized(2, effectiveBudget)) return BUDGET_EXCEEDED; // "[]"

          const outArr: unknown[] = [];
          const len = obj.length;
          let populatedKeys: string[] | null = null;
          try {
            if (len > 1024) {
              const ks = Object.keys(obj);
              if (ks.length < len) populatedKeys = ks.filter((k) => /^\d+$/.test(k));
            }
          } catch {
            serializedBytes = arrOpenSavedBytes;
            const errMarker = "[REDACTED:SANITIZATION_ERROR]";
            if (!tryReserveSerialized(jsonStringByteLength(errMarker), effectiveBudget)) return BUDGET_EXCEEDED;
            redacted = true;
            truncatedOrFailedClosed = true;
            findings.push({ boundary, path, rule: "ERROR:OWN_KEYS_FAILED", source: "error" });
            return errMarker;
          }

          const isSparse = populatedKeys !== null;
          const totalItems = isSparse ? populatedKeys!.length : len;

          const tryAppendArraySentinel = (
            sentinel: string,
            sentinelBytes: number,
            rule: "LIMIT:MAX_SERIALIZED_BYTES" | "LIMIT:MAX_TRAVERSAL_BYTES" | "LIMIT:MAX_NODES" | "LIMIT:SPARSE_ARRAY",
          ): boolean => {
            const sep = outArr.length > 0 ? 1 : 0;
            if (!tryReserveSerialized(sep + sentinelBytes, effectiveBudget)) return false;
            outArr.push(sentinel);
            redacted = true;
            truncatedOrFailedClosed = true;
            findings.push({ boundary, path, rule, source: "limit" });
            return true;
          };

          let containerTruncated = false;

          for (let idx = 0; idx < totalItems; idx++) {
            const hasMore = idx + 1 < totalItems;
            const sep = outArr.length > 0 ? 1 : 0;
            const reserveForSentinel = hasMore
              ? 1 + ARRAY_OUTPUT_SENTINEL_BYTES
              : isSparse
                ? 1 + ARRAY_SPARSE_SENTINEL_BYTES
                : 0;

            if (idx >= limits.maxNodes || nodeCount >= limits.maxNodes) {
              if (!tryAppendArraySentinel("[REDACTED:NODE_LIMIT]", ARRAY_NODE_SENTINEL_BYTES, "LIMIT:MAX_NODES")) {
                serializedBytes = arrOpenSavedBytes;
                return BUDGET_EXCEEDED;
              }
              containerTruncated = true;
              break;
            }

            if (traversalBytes >= limits.maxTraversalBytes) {
              if (!tryAppendArraySentinel(ROOT_OUTPUT_LIMIT_MARKER, ARRAY_OUTPUT_SENTINEL_BYTES, "LIMIT:MAX_TRAVERSAL_BYTES")) {
                serializedBytes = arrOpenSavedBytes;
                return BUDGET_EXCEEDED;
              }
              containerTruncated = true;
              break;
            }

            const elemKey = isSparse ? populatedKeys![idx] : String(idx);
            const elemPath = `${path}[${elemKey}]`;
            const elemBudget = effectiveBudget - reserveForSentinel;

            const savedBytes = serializedBytes;
            const savedFindingsLen = findings.length;
            const savedRedacted = redacted;
            const savedTruncated = truncatedOrFailedClosed;

            if (!tryReserveSerialized(sep, elemBudget)) {
              serializedBytes = savedBytes;
              if (!tryAppendArraySentinel(ROOT_OUTPUT_LIMIT_MARKER, ARRAY_OUTPUT_SENTINEL_BYTES, "LIMIT:MAX_SERIALIZED_BYTES")) {
                serializedBytes = arrOpenSavedBytes;
                return BUDGET_EXCEEDED;
              }
              containerTruncated = true;
              break;
            }

            let item: unknown;
            let readOk = true;
            try {
              item = isSparse ? (obj as unknown as Record<string, unknown>)[elemKey] : obj[idx];
            } catch {
              readOk = false;
            }

            if (!readOk) {
              const errMarker = "[REDACTED:PROPERTY_ACCESS_ERROR]";
              const errBytes = jsonStringByteLength(errMarker);
              if (!tryReserveSerialized(errBytes, elemBudget)) {
                serializedBytes = savedBytes;
                findings.length = savedFindingsLen;
                redacted = savedRedacted;
                truncatedOrFailedClosed = savedTruncated;
                if (!tryAppendArraySentinel(ROOT_OUTPUT_LIMIT_MARKER, ARRAY_OUTPUT_SENTINEL_BYTES, "LIMIT:MAX_SERIALIZED_BYTES")) {
                  serializedBytes = arrOpenSavedBytes;
                  return BUDGET_EXCEEDED;
                }
                containerTruncated = true;
                break;
              }
              outArr.push(errMarker);
              redacted = true;
              truncatedOrFailedClosed = true;
              findings.push({ boundary, path: elemPath, rule: "ERROR:PROPERTY_ACCESS_ERROR", source: "error" });
              continue;
            }

            const sanitizedElem = visit(item, elemPath, depth + 1, elemBudget);
            if (sanitizedElem === BUDGET_EXCEEDED) {
              // Roll back partial element bytes and child limit findings so this container emits exactly ONE sentinel & ONE finding.
              serializedBytes = savedBytes;
              findings.length = savedFindingsLen;
              redacted = savedRedacted;
              truncatedOrFailedClosed = savedTruncated;
              const rule = traversalBytes > limits.maxTraversalBytes ? "LIMIT:MAX_TRAVERSAL_BYTES" : "LIMIT:MAX_SERIALIZED_BYTES";
              if (!tryAppendArraySentinel(ROOT_OUTPUT_LIMIT_MARKER, ARRAY_OUTPUT_SENTINEL_BYTES, rule)) {
                serializedBytes = arrOpenSavedBytes;
                return BUDGET_EXCEEDED;
              }
              containerTruncated = true;
              break;
            }

            outArr.push(sanitizedElem);
          }

          if (isSparse && !containerTruncated) {
            if (!tryAppendArraySentinel("[REDACTED:SPARSE_ARRAY_COMPACTED]", ARRAY_SPARSE_SENTINEL_BYTES, "LIMIT:SPARSE_ARRAY")) {
              if (!tryAppendArraySentinel(ROOT_OUTPUT_LIMIT_MARKER, ARRAY_OUTPUT_SENTINEL_BYTES, "LIMIT:MAX_SERIALIZED_BYTES")) {
                serializedBytes = arrOpenSavedBytes;
                return BUDGET_EXCEEDED;
              }
            }
          }

          return outArr;
        }

        // SR-01: Single-read descriptor-validated SecretRefEnvelope (never re-reads obj).
        if (preserveSecretRefs) {
          const validatedRef = extractValidatedSecretRef(obj);
          if (validatedRef !== null) {
            const refBytes = measureSerializedJsonUtf8Bytes(validatedRef) ?? 64;
            if (!tryReserveSerialized(refBytes, effectiveBudget)) return BUDGET_EXCEEDED;
            return validatedRef;
          }
        }

        let keys: string[];
        try {
          keys = Object.keys(obj);
        } catch {
          const errMarker = "[REDACTED:SANITIZATION_ERROR]";
          if (!tryReserveSerialized(jsonStringByteLength(errMarker), effectiveBudget)) return BUDGET_EXCEEDED;
          redacted = true;
          truncatedOrFailedClosed = true;
          findings.push({ boundary, path, rule: "ERROR:OWN_KEYS_FAILED", source: "error" });
          return errMarker;
        }

        // SR-02 & SR-04: Single-pass bounded snapshot of own enumerable properties.
        const truncatedByKeyLimit = keys.length > limits.maxNodes;
        const scanKeys = truncatedByKeyLimit ? keys.slice(0, limits.maxNodes) : keys;
        const snapshot: PropSnapshotEntry[] = [];
        for (const k of scanKeys) {
          if (FORBIDDEN_PROTO_KEYS.has(k)) continue;
          try {
            snapshot.push({ key: k, ok: true, value: (obj as Record<string, unknown>)[k] });
          } catch {
            snapshot.push({ key: k, ok: false });
          }
        }

        // Serialized `{ type: "Buffer", data: [...] }` check using snapshot only (zero second reads).
        if (!truncatedByKeyLimit && snapshot.length === 2) {
          const tEntry = snapshot.find((e) => e.key === "type");
          const dEntry = snapshot.find((e) => e.key === "data");
          if (tEntry?.ok && dEntry?.ok && tEntry.value === "Buffer" && Array.isArray(dEntry.value)) {
            const byteLen = dEntry.value.length;
            const marker = preserveByteSizeMarkers ? `<${byteLen} bytes>` : `[REDACTED:BINARY:${byteLen}B]`;
            if (!tryReserveSerialized(jsonStringByteLength(marker), effectiveBudget)) return BUDGET_EXCEEDED;
            redacted = true;
            findings.push({ boundary, path, rule: "VALUE:BINARY_JSON", source: "value_direct" });
            return marker;
          }
        }

        // SR-02: GTM `{ key, value }` pair classification uses the exact same snapshot.
        let sensitivePairRule: string | undefined;
        if (keyPolicy.inspectKeyValuePairs) {
          const keyEntry = snapshot.find((e) => e.key === "key");
          const valEntry = snapshot.find((e) => e.key === "value");
          if (keyEntry && valEntry) {
            if (!keyEntry.ok) {
              const errMarker = "[REDACTED:SANITIZATION_ERROR]";
              if (!tryReserveSerialized(jsonStringByteLength(errMarker), effectiveBudget)) return BUDGET_EXCEEDED;
              redacted = true;
              truncatedOrFailedClosed = true;
              findings.push({ boundary, path, rule: "ERROR:PROPERTY_ACCESS_ERROR", source: "error" });
              return errMarker;
            }
            if (typeof keyEntry.value === "string") {
              const cls = classifyKey(keyEntry.value, keyPolicy);
              if (cls.sensitive) sensitivePairRule = cls.matchedRule;
            }
          }
        }

        // SR-04: Strict pre-write serialized budget for objects; strictly ONE sentinel & ONE finding per truncated object.
        const objOpenSavedBytes = serializedBytes;
        if (!tryReserveSerialized(2, effectiveBudget)) return BUDGET_EXCEEDED; // "{}"

        const outObj: Record<string, unknown> = {};
        let emittedProps = 0;
        let containerTruncated = false;

        const tryEmitObjectSentinel = (
          sentinel: string,
          sentinelPropBytes: number,
          rule: "LIMIT:MAX_SERIALIZED_BYTES" | "LIMIT:MAX_TRAVERSAL_BYTES" | "LIMIT:MAX_NODES",
        ): boolean => {
          const sep = emittedProps > 0 ? 1 : 0;
          if (!tryReserveSerialized(sep + sentinelPropBytes, effectiveBudget)) return false;
          defineSafeProp(outObj, "__truncated", sentinel);
          emittedProps++;
          redacted = true;
          truncatedOrFailedClosed = true;
          findings.push({ boundary, path, rule, source: "limit" });
          return true;
        };

        for (let idx = 0; idx < snapshot.length; idx++) {
          const entry = snapshot[idx];
          const k = entry.key;
          const propPath = path === "$" ? `$.${k}` : `${path}.${k}`;
          const hasMore = idx + 1 < snapshot.length || truncatedByKeyLimit;
          const sep = emittedProps > 0 ? 1 : 0;
          const keyBytes = jsonStringByteLength(k) + 1; // `"key":`
          const reserveForSentinel = hasMore ? 1 + OBJ_OUTPUT_SENTINEL_PROP_BYTES : 0;
          const propBudget = effectiveBudget - reserveForSentinel;

          if (traversalBytes >= limits.maxTraversalBytes) {
            if (!tryEmitObjectSentinel(ROOT_OUTPUT_LIMIT_MARKER, OBJ_OUTPUT_SENTINEL_PROP_BYTES, "LIMIT:MAX_TRAVERSAL_BYTES")) {
              serializedBytes = objOpenSavedBytes;
              return BUDGET_EXCEEDED;
            }
            containerTruncated = true;
            break;
          }

          const savedBytes = serializedBytes;
          const savedFindingsLen = findings.length;
          const savedRedacted = redacted;
          const savedTruncated = truncatedOrFailedClosed;

          const rollbackAndTruncate = (): boolean => {
            serializedBytes = savedBytes;
            findings.length = savedFindingsLen;
            redacted = savedRedacted;
            truncatedOrFailedClosed = savedTruncated;
            const rule = traversalBytes > limits.maxTraversalBytes ? "LIMIT:MAX_TRAVERSAL_BYTES" : "LIMIT:MAX_SERIALIZED_BYTES";
            if (!tryEmitObjectSentinel(ROOT_OUTPUT_LIMIT_MARKER, OBJ_OUTPUT_SENTINEL_PROP_BYTES, rule)) {
              serializedBytes = objOpenSavedBytes;
              return false;
            }
            containerTruncated = true;
            return true;
          };

          if (!tryReserveSerialized(sep + keyBytes, propBudget)) {
            if (!rollbackAndTruncate()) return BUDGET_EXCEEDED;
            break;
          }

          if (!entry.ok) {
            const errMarker = "[REDACTED:PROPERTY_ACCESS_ERROR]";
            if (!tryReserveSerialized(jsonStringByteLength(errMarker), propBudget)) {
              if (!rollbackAndTruncate()) return BUDGET_EXCEEDED;
              break;
            }
            defineSafeProp(outObj, k, errMarker);
            emittedProps++;
            redacted = true;
            truncatedOrFailedClosed = true;
            findings.push({ boundary, path: propPath, rule: "ERROR:PROPERTY_ACCESS_ERROR", source: "error" });
            continue;
          }

          const rawPropVal = entry.value;

          // SR-01: Single-read SecretRef preservation even under a sensitive key name.
          if (preserveSecretRefs) {
            const validatedPropRef = extractValidatedSecretRef(rawPropVal);
            if (validatedPropRef !== null) {
              const refBytes = measureSerializedJsonUtf8Bytes(validatedPropRef) ?? 64;
              if (!tryReserveSerialized(refBytes, propBudget)) {
                if (!rollbackAndTruncate()) return BUDGET_EXCEEDED;
                break;
              }
              defineSafeProp(outObj, k, validatedPropRef);
              emittedProps++;
              continue;
            }
          }

          // GTM parameter pair `{ key: "api_secret", value: "..." }` redacts `value` while keeping `key`.
          if (k === "value" && sensitivePairRule !== undefined) {
            const marker = `[REDACTED:KEY:${sensitivePairRule}]`;
            if (!tryReserveSerialized(jsonStringByteLength(marker), propBudget)) {
              if (!rollbackAndTruncate()) return BUDGET_EXCEEDED;
              break;
            }
            defineSafeProp(outObj, k, marker);
            emittedProps++;
            redacted = true;
            findings.push({ boundary, path: propPath, rule: `KEY_PAIR:${sensitivePairRule}`, source: "key_value_pair" });
            continue;
          }

          // Stage A: Controlled exact/suffix key classification (budget checked BEFORE writing!).
          const keyCls = classifyKey(k, keyPolicy);
          if (keyCls.sensitive) {
            const marker = `[REDACTED:KEY:${keyCls.matchedRule}]`;
            if (!tryReserveSerialized(jsonStringByteLength(marker), propBudget)) {
              if (!rollbackAndTruncate()) return BUDGET_EXCEEDED;
              break;
            }
            defineSafeProp(outObj, k, marker);
            emittedProps++;
            redacted = true;
            findings.push({ boundary, path: propPath, rule: `KEY:${keyCls.matchedRule}`, source: "key" });
            continue;
          }

          // Undefined object values are omitted by JSON.stringify; refund key+sep bytes cleanly.
          if (rawPropVal === undefined) {
            serializedBytes = savedBytes;
            defineSafeProp(outObj, k, undefined);
            continue;
          }

          const sanitizedProp = visit(rawPropVal, propPath, depth + 1, propBudget);
          if (sanitizedProp === BUDGET_EXCEEDED) {
            if (!rollbackAndTruncate()) return BUDGET_EXCEEDED;
            break;
          }

          defineSafeProp(outObj, k, sanitizedProp);
          emittedProps++;
        }

        if (truncatedByKeyLimit && !containerTruncated) {
          if (!tryEmitObjectSentinel("[REDACTED:NODE_LIMIT]", OBJ_NODE_SENTINEL_PROP_BYTES, "LIMIT:MAX_NODES")) {
            if (!tryEmitObjectSentinel(ROOT_OUTPUT_LIMIT_MARKER, OBJ_OUTPUT_SENTINEL_PROP_BYTES, "LIMIT:MAX_SERIALIZED_BYTES")) {
              serializedBytes = objOpenSavedBytes;
              return BUDGET_EXCEEDED;
            }
          }
        }

        return outObj;
      } catch {
        const errMarker = "[REDACTED:SANITIZATION_ERROR]";
        if (!tryReserveSerialized(jsonStringByteLength(errMarker), effectiveBudget)) return BUDGET_EXCEEDED;
        redacted = true;
        truncatedOrFailedClosed = true;
        findings.push({ boundary, path, rule: "ERROR:SANITIZATION_ERROR", source: "error" });
        return errMarker;
      } finally {
        ancestors.delete(obj);
      }
    };

    let sanitized = visit(input, "$", 0, limits.maxSerializedBytes);

    if (sanitized === BUDGET_EXCEEDED) {
      sanitized = ROOT_OUTPUT_LIMIT_MARKER;
      const rule = traversalBytes > limits.maxTraversalBytes ? "LIMIT:MAX_TRAVERSAL_BYTES" : "LIMIT:MAX_SERIALIZED_BYTES";
      recordBudgetLimit("$", rule);
    } else {
      // Defense-in-depth exact verification: never trust an internal counter alone as proof of strict serialized size.
      const actualBytes = measureSerializedJsonUtf8Bytes(sanitized);
      if (actualBytes === null) {
        // BF-01-B: Never silently bypass verification when serialization fails; emit a JSON-serializable root fallback within budget.
        sanitized =
          SANITIZATION_ERROR_MARKER_BYTES <= limits.maxSerializedBytes
            ? SANITIZATION_ERROR_MARKER
            : ROOT_OUTPUT_LIMIT_MARKER;
        redacted = true;
        truncatedOrFailedClosed = true;
        findings.push({ boundary, path: "$", rule: "ERROR:NON_SERIALIZABLE_OUTPUT", source: "error" });
      } else if (actualBytes > limits.maxSerializedBytes) {
        sanitized = ROOT_OUTPUT_LIMIT_MARKER;
        recordBudgetLimit("$", "LIMIT:MAX_SERIALIZED_BYTES");
      }
    }

    return {
      value: sanitized,
      redacted,
      findings,
      truncatedOrFailedClosed,
    };
  } catch {
    return {
      value: "[REDACTED:SANITIZATION_ERROR]",
      redacted: true,
      findings: [{ boundary, path: "$", rule: "ERROR:SANITIZATION_ERROR", source: "error" }],
      truncatedOrFailedClosed: true,
    };
  }
}

// ============================================================================
// Standalone Allowlist-Only SDK Error Extractor (`redactError`, SR-09)
// Never reads or serializes config, request, req, res, headers, raw bodies, or stack.
// Single-read snapshot for SDK error entries; never falls back to raw unsanitized error data.
// ============================================================================

function isPlainRecord(x: unknown): x is Record<string, unknown> {
  if (!x || typeof x !== "object" || Array.isArray(x)) return false;
  try {
    const proto = Object.getPrototypeOf(x);
    return proto === Object.prototype || proto === null;
  } catch {
    return false;
  }
}

function safeReadProp(obj: unknown, key: string): { ok: true; value: unknown } | { ok: false } {
  if (!obj || (typeof obj !== "object" && typeof obj !== "function")) return { ok: true, value: undefined };
  try {
    return { ok: true, value: (obj as Record<string, unknown>)[key] };
  } catch {
    return { ok: false };
  }
}

function formatSafeAdsErrorCode(rawCode: unknown): string {
  if (typeof rawCode === "string" || typeof rawCode === "number" || typeof rawCode === "boolean") {
    const s = String(rawCode);
    return SAFE_IDENTIFIER_RE.test(s) ? s : "";
  }
  if (!isPlainRecord(rawCode)) return "";
  try {
    const safePairs: string[] = [];
    for (const k of Object.keys(rawCode).slice(0, 8)) {
      if (!SAFE_IDENTIFIER_RE.test(k)) continue;
      const vRead = safeReadProp(rawCode, k);
      if (!vRead.ok) return "";
      const v = vRead.value;
      if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
        const sv = String(v);
        if (SAFE_IDENTIFIER_RE.test(sv)) {
          safePairs.push(`${JSON.stringify(k)}:${typeof v === "string" ? JSON.stringify(sv) : sv}`);
        }
      }
    }
    return safePairs.length ? `{${safePairs.join(",")}}` : "";
  } catch {
    return "";
  }
}

interface SdkErrorEntrySnapshot {
  readonly index: number;
  readonly message: unknown;
  readonly errorCode: unknown;
  readonly location: unknown;
  readonly policyViolationDetails: unknown;
}

export function redactError(err: unknown, options?: SafeErrorExtractionOptions): RedactedErrorOutput {
  const boundary = options?.boundary ?? "error";
  const maxCauseDepth = Math.max(0, Math.min(10, options?.maxCauseDepth ?? 5));
  const maxErrorEntries = Math.max(1, Math.min(100, options?.maxErrorEntries ?? 20));
  const maxMessageBytes = Math.max(128, Math.min(65_536, options?.maxMessageBytes ?? 8192));

  const limits = resolveLimits({ maxStringBytes: maxMessageBytes, maxSerializedBytes: maxMessageBytes * 2 });
  const findings: RedactionFinding[] = [];
  let redacted = false;
  let failedClosed = false;
  const seen = new WeakSet<object>();

  const scrub = (s: string, path: string): string => {
    const r = redactStringInternal(s, boundary, path, limits, "detect_and_redact");
    if (r.redacted) redacted = true;
    if (r.truncatedOrFailedClosed) failedClosed = true;
    if (r.findings.length) findings.push(...r.findings);
    return r.value;
  };

  const extractOne = (target: unknown, path: string): { text: string; fatal: boolean } => {
    if (target === null || target === undefined) return { text: "Unknown error", fatal: false };
    if (typeof target === "string") return { text: scrub(target, path), fatal: false };
    if (typeof target === "number" || typeof target === "boolean") return { text: String(target), fatal: false };
    if (typeof target !== "object") return { text: "Unexpected error value (details omitted)", fatal: false };

    if (seen.has(target)) {
      redacted = true;
      findings.push({ boundary, path, rule: "LIMIT:CIRCULAR_ERROR_CAUSE", source: "limit" });
      return { text: "[REDACTED:CIRCULAR_CAUSE]", fatal: false };
    }
    seen.add(target);

    // 1. Single-read snapshot for Google Ads / SDK `errors[]` array (SR-09).
    const errorsProp = safeReadProp(target, "errors");
    if (!errorsProp.ok) {
      failedClosed = true;
      redacted = true;
      findings.push({ boundary, path: `${path}.errors`, rule: "ERROR:PROPERTY_ACCESS_ERROR", source: "error" });
      return { text: "[REDACTED:ERROR_SANITIZATION_FAILED]", fatal: true };
    }

    let entrySnapshots: SdkErrorEntrySnapshot[] = [];
    let hasAdsShape = false;

    if (Array.isArray(errorsProp.value) && errorsProp.value.length > 0) {
      const slice = errorsProp.value.slice(0, maxErrorEntries);
      for (let i = 0; i < slice.length; i++) {
        const entry = slice[i];
        if (!entry || typeof entry !== "object") continue;
        const msgP = safeReadProp(entry, "message");
        const ecP = safeReadProp(entry, "error_code");
        const locP = safeReadProp(entry, "location");
        const detP = safeReadProp(entry, "details");
        if (!msgP.ok || !ecP.ok || !locP.ok || !detP.ok) {
          failedClosed = true;
          redacted = true;
          findings.push({ boundary, path: `${path}.errors[${i}]`, rule: "ERROR:PROPERTY_ACCESS_ERROR", source: "error" });
          return { text: "[REDACTED:ERROR_SANITIZATION_FAILED]", fatal: true };
        }
        const pvP =
          detP.value && typeof detP.value === "object"
            ? safeReadProp(detP.value, "policy_violation_details")
            : { ok: true as const, value: undefined };
        if (!pvP.ok) {
          failedClosed = true;
          redacted = true;
          findings.push({ boundary, path: `${path}.errors[${i}].details`, rule: "ERROR:PROPERTY_ACCESS_ERROR", source: "error" });
          return { text: "[REDACTED:ERROR_SANITIZATION_FAILED]", fatal: true };
        }
        if (ecP.value !== undefined || locP.value !== undefined || pvP.value !== undefined) {
          hasAdsShape = true;
        }
        entrySnapshots.push({
          index: i,
          message: msgP.value,
          errorCode: ecP.value,
          location: locP.value,
          policyViolationDetails: pvP.value,
        });
      }

      if (hasAdsShape) {
        const adsLines: string[] = [];
        for (const snap of entrySnapshots) {
          const msg =
            typeof snap.message === "string"
              ? scrub(snap.message, `${path}.errors[${snap.index}].message`)
              : "Unknown error";
          const code = formatSafeAdsErrorCode(snap.errorCode);

          let fieldPath = "";
          if (snap.location && typeof snap.location === "object") {
            const fpe = safeReadProp(snap.location, "field_path_elements");
            if (!fpe.ok) {
              failedClosed = true;
              redacted = true;
              return { text: "[REDACTED:ERROR_SANITIZATION_FAILED]", fatal: true };
            }
            if (Array.isArray(fpe.value)) {
              const segs: string[] = [];
              for (const el of fpe.value.slice(0, 16)) {
                if (!el || typeof el !== "object") continue;
                const fn = safeReadProp(el, "field_name");
                const idx = safeReadProp(el, "index");
                if (fn.ok && typeof fn.value === "string" && SAFE_IDENTIFIER_RE.test(fn.value)) {
                  const idxStr =
                    idx.ok && typeof idx.value === "number" && Number.isInteger(idx.value) ? `[${idx.value}]` : "";
                  segs.push(`${fn.value}${idxStr}`);
                }
              }
              fieldPath = segs.join(".");
            }
          }

          let policyStr = "";
          if (snap.policyViolationDetails && typeof snap.policyViolationDetails === "object") {
            const keyP = safeReadProp(snap.policyViolationDetails, "key");
            const exemptP = safeReadProp(snap.policyViolationDetails, "is_exemptible");
            if (!keyP.ok || !exemptP.ok) {
              failedClosed = true;
              redacted = true;
              return { text: "[REDACTED:ERROR_SANITIZATION_FAILED]", fatal: true };
            }
            let policyName = "";
            let violatingText = "";
            if (keyP.value && typeof keyP.value === "object") {
              const pn = safeReadProp(keyP.value, "policy_name");
              const vt = safeReadProp(keyP.value, "violating_text");
              if (!pn.ok || !vt.ok) {
                failedClosed = true;
                redacted = true;
                return { text: "[REDACTED:ERROR_SANITIZATION_FAILED]", fatal: true };
              }
              if (typeof pn.value === "string") policyName = scrub(pn.value, `${path}.errors[${snap.index}].policy_name`);
              if (typeof vt.value === "string") {
                violatingText = scrub(vt.value, `${path}.errors[${snap.index}].violating_text`);
              }
            }
            const head = [policyName, violatingText ? `"${violatingText}"` : ""].filter(Boolean).join(": ");
            const exempt = typeof exemptP.value === "boolean" ? `, exemptible=${exemptP.value}` : "";
            if (head) policyStr = ` [${head}${exempt}]`;
          }

          adsLines.push([`- ${msg}${policyStr}`, code, fieldPath ? `at ${fieldPath}` : ""].filter(Boolean).join(" "));
        }
        return { text: adsLines.join("\n"), fatal: false };
      }
    }

    // 2. Structured `response.data` (never reads response.headers, response.config, response.request, or raw body strings).
    const respProp = safeReadProp(target, "response");
    if (!respProp.ok) {
      failedClosed = true;
      redacted = true;
      return { text: "[REDACTED:ERROR_SANITIZATION_FAILED]", fatal: true };
    }
    let httpStatus: number | undefined;
    if (respProp.value && typeof respProp.value === "object") {
      const statusP = safeReadProp(respProp.value, "status");
      if (
        statusP.ok &&
        typeof statusP.value === "number" &&
        Number.isInteger(statusP.value) &&
        statusP.value >= 100 &&
        statusP.value <= 599
      ) {
        httpStatus = statusP.value;
      }
      const dataP = safeReadProp(respProp.value, "data");
      if (!dataP.ok) {
        failedClosed = true;
        redacted = true;
        return { text: "[REDACTED:ERROR_SANITIZATION_FAILED]", fatal: true };
      }
      if (isPlainRecord(dataP.value)) {
        const apiErrP = safeReadProp(dataP.value, "error");
        const descP = safeReadProp(dataP.value, "error_description");
        if (!apiErrP.ok || !descP.ok) {
          failedClosed = true;
          redacted = true;
          return { text: "[REDACTED:ERROR_SANITIZATION_FAILED]", fatal: true };
        }
        if (typeof apiErrP.value === "string" && apiErrP.value.length > 0) {
          const cleanErr = scrub(apiErrP.value, `${path}.response.data.error`);
          if (typeof descP.value === "string" && descP.value.length > 0) {
            return { text: `${cleanErr}: ${scrub(descP.value, `${path}.response.data.error_description`)}`, fatal: false };
          }
          return { text: cleanErr, fatal: false };
        }
        if (isPlainRecord(apiErrP.value)) {
          const nestedMsgP = safeReadProp(apiErrP.value, "message");
          const nestedErrorsP = safeReadProp(apiErrP.value, "errors");
          if (!nestedMsgP.ok || !nestedErrorsP.ok) {
            failedClosed = true;
            redacted = true;
            return { text: "[REDACTED:ERROR_SANITIZATION_FAILED]", fatal: true };
          }
          if (typeof nestedMsgP.value === "string" && nestedMsgP.value.length > 0) {
            return { text: scrub(nestedMsgP.value, `${path}.response.data.error.message`), fatal: false };
          }
          if (Array.isArray(nestedErrorsP.value) && nestedErrorsP.value.length > 0) {
            const msgs = nestedErrorsP.value
              .slice(0, maxErrorEntries)
              .map((item, idx) => {
                const m = safeReadProp(item, "message");
                return m.ok && typeof m.value === "string"
                  ? scrub(m.value, `${path}.response.data.error.errors[${idx}].message`)
                  : "";
              })
              .filter(Boolean);
            if (msgs.length) return { text: msgs.join("; "), fatal: false };
          }
        }
      }
    }

    // 3. Generic SDK `errors[]` messages (reuses single-read snapshot — zero duplicate reads).
    if (entrySnapshots.length > 0) {
      const msgs = entrySnapshots.map((snap) =>
        typeof snap.message === "string" ? scrub(snap.message, `${path}.errors[${snap.index}].message`) : "Unknown error",
      );
      return { text: msgs.join("; "), fatal: false };
    }

    // 4. Top-level `error` + `error_description`.
    const topErrP = safeReadProp(target, "error");
    const topDescP = safeReadProp(target, "error_description");
    if (!topErrP.ok || !topDescP.ok) {
      failedClosed = true;
      redacted = true;
      return { text: "[REDACTED:ERROR_SANITIZATION_FAILED]", fatal: true };
    }
    if (typeof topErrP.value === "string" && topErrP.value.length > 0) {
      const cleanTop = scrub(topErrP.value, `${path}.error`);
      if (typeof topDescP.value === "string" && topDescP.value.length > 0) {
        return { text: `${cleanTop}: ${scrub(topDescP.value, `${path}.error_description`)}`, fatal: false };
      }
      return { text: cleanTop, fatal: false };
    }

    // 5. `Error.message` (strictly string only).
    const msgP = safeReadProp(target, "message");
    if (!msgP.ok) {
      failedClosed = true;
      redacted = true;
      return { text: "[REDACTED:ERROR_SANITIZATION_FAILED]", fatal: true };
    }
    if (typeof msgP.value === "string" && msgP.value.length > 0) {
      return { text: scrub(msgP.value, `${path}.message`), fatal: false };
    }

    // 6. Safe HTTP status fallback when raw response body was omitted.
    if (httpStatus !== undefined) {
      return { text: `HTTP ${httpStatus} (response body omitted)`, fatal: false };
    }

    // 7. Safe fallback for arbitrary unrecognized objects (NEVER calls JSON.stringify(err)).
    const nameP = safeReadProp(target, "name");
    if (nameP.ok && typeof nameP.value === "string" && nameP.value !== "Object" && SAFE_IDENTIFIER_RE.test(nameP.value)) {
      return { text: `${nameP.value}: Unexpected error object (details omitted)`, fatal: false };
    }
    return { text: "Unexpected error object (details omitted)", fatal: false };
  };

  try {
    const primary = extractOne(err, "$");
    // SR-09: If the primary extraction failed closed, stop immediately without redundant `Caused by:` failure text.
    if (primary.fatal) {
      return {
        message: "[REDACTED:ERROR_SANITIZATION_FAILED]",
        redacted: true,
        findings,
        failedClosed: true,
      };
    }

    const parts: string[] = [primary.text];

    let current: unknown = err;
    for (let d = 1; d <= maxCauseDepth; d++) {
      if (!current || typeof current !== "object") break;
      const causeP = safeReadProp(current, "cause");
      if (!causeP.ok) {
        failedClosed = true;
        redacted = true;
        findings.push({ boundary, path: `$.cause[${d}]`, rule: "ERROR:PROPERTY_ACCESS_ERROR", source: "error" });
        parts.push("Caused by: [REDACTED:ERROR_SANITIZATION_FAILED]");
        break;
      }
      if (causeP.value === undefined || causeP.value === null) break;
      const causeRes = extractOne(causeP.value, `$.cause[${d}]`);
      if (causeRes.fatal) {
        parts.push("Caused by: [REDACTED:ERROR_SANITIZATION_FAILED]");
        break;
      }
      if (causeRes.text && causeRes.text !== parts[parts.length - 1]) {
        parts.push(`Caused by: ${causeRes.text}`);
      }
      if (causeRes.text === "[REDACTED:CIRCULAR_CAUSE]") break;
      current = causeP.value;
    }

    let combined = parts.join(" | ");
    const combinedBytes = utf8ByteLength(combined);
    if (combinedBytes > maxMessageBytes) {
      combined = `${cutSanitizedStringAtBoundary(combined, maxMessageBytes)}...[REDACTED:STRING_TRUNCATED:${combinedBytes}B]`;
      redacted = true;
      failedClosed = true;
      findings.push({ boundary, path: "$", rule: "LIMIT:MAX_MESSAGE_BYTES", source: "limit" });
    }

    return {
      message: combined,
      redacted,
      findings,
      failedClosed,
    };
  } catch {
    return {
      message: "[REDACTED:ERROR_SANITIZATION_FAILED]",
      redacted: true,
      findings: [{ boundary, path: "$", rule: "ERROR:ERROR_SANITIZATION_FAILED", source: "error" }],
      failedClosed: true,
    };
  }
}
