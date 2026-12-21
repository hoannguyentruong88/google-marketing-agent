// Turn any Google client or runtime error into readable, sanitized text (one place for every product).
// Uses the centralized redaction engine (boundary: "error"): never throws, never dumps stacks,
// never reads/serializes SDK config/headers/request/raw bodies, and fails closed on hostile inputs.

import { redactError } from "./redaction.js";

export function formatError(err: unknown): string {
  return redactError(err, { boundary: "error" }).message;
}
