import { parseStrictIsoTimestamp } from "./provenance-integrity.js";

export type KeyLifecycleAction = "REGISTERED" | "ROTATED" | "REVOKED";

export interface KeyLifecycleEvent {
  eventId: string;
  keyId: string;
  action: KeyLifecycleAction;
  occurredAt: string;
  replacementKeyId?: string;
  reason?: string;
}

export type KeyLifecycleValidation =
  | {
      status: "VALID";
      activeKeyIds: string[];
      revokedKeyIds: string[];
      eventCount: number;
    }
  | {
      status: "INVALID_HISTORY";
      reason: string;
      eventId?: string;
    };

/**
 * Validates caller-supplied lifecycle history in chronological order.
 * This is a deterministic consistency check, not a tamper-proof audit log:
 * callers remain responsible for authenticating and preserving the events.
 */
export function validateKeyLifecycleHistory(
  events: KeyLifecycleEvent[],
): KeyLifecycleValidation {
  if (!Array.isArray(events)) {
    return { status: "INVALID_HISTORY", reason: "Lifecycle history must be an array" };
  }

  const eventIds = new Set<string>();
  const keyStates = new Map<string, "ACTIVE" | "REVOKED">();
  let previousTime = Number.NEGATIVE_INFINITY;

  for (const event of events) {
    if (!event || typeof event !== "object" ||
        typeof event.eventId !== "string" || event.eventId.trim().length === 0 ||
        typeof event.keyId !== "string" || event.keyId.trim().length === 0 ||
        !["REGISTERED", "ROTATED", "REVOKED"].includes(event.action)) {
      return { status: "INVALID_HISTORY", reason: "Lifecycle event fields are invalid" };
    }
    if (eventIds.has(event.eventId)) {
      return { status: "INVALID_HISTORY", reason: "Duplicate lifecycle event ID", eventId: event.eventId };
    }
    eventIds.add(event.eventId);

    const parsedTime = parseStrictIsoTimestamp(event.occurredAt);
    if (!parsedTime.ok || parsedTime.epochMs < previousTime) {
      return { status: "INVALID_HISTORY", reason: "Events must have valid, non-decreasing timestamps", eventId: event.eventId };
    }
    previousTime = parsedTime.epochMs;

    const state = keyStates.get(event.keyId);
    if (event.action === "REGISTERED") {
      if (state !== undefined || event.replacementKeyId !== undefined) {
        return { status: "INVALID_HISTORY", reason: "A key can be registered only once and cannot have a replacement", eventId: event.eventId };
      }
      keyStates.set(event.keyId, "ACTIVE");
      continue;
    }

    if (state !== "ACTIVE") {
      return { status: "INVALID_HISTORY", reason: "Only an active registered key can be rotated or revoked", eventId: event.eventId };
    }

    if (event.action === "ROTATED") {
      if (typeof event.replacementKeyId !== "string" ||
          event.replacementKeyId.trim().length === 0 ||
          event.replacementKeyId === event.keyId ||
          keyStates.has(event.replacementKeyId)) {
        return { status: "INVALID_HISTORY", reason: "Rotation requires a new, unused replacement key ID", eventId: event.eventId };
      }
      keyStates.set(event.keyId, "REVOKED");
      keyStates.set(event.replacementKeyId, "ACTIVE");
    } else {
      if (event.replacementKeyId !== undefined) {
        return { status: "INVALID_HISTORY", reason: "Revocation cannot specify a replacement key", eventId: event.eventId };
      }
      keyStates.set(event.keyId, "REVOKED");
    }
  }

  return {
    status: "VALID",
    activeKeyIds: [...keyStates].filter(([, state]) => state === "ACTIVE").map(([id]) => id).sort(),
    revokedKeyIds: [...keyStates].filter(([, state]) => state === "REVOKED").map(([id]) => id).sort(),
    eventCount: events.length,
  };
}
