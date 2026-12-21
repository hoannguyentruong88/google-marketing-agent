import type { TrustedEd25519Key } from "./key-registry.js";
import { validateKeyLifecycleHistory, type KeyLifecycleEvent } from "./key-lifecycle.js";

export type RegistryLifecycleConsistency =
  | { status: "CONSISTENT"; activeKeyIds: string[]; revokedKeyIds: string[]; registryKeyCount: number }
  | { status: "INCONSISTENT"; reason: string; keyId?: string }
  | { status: "INVALID_INPUT"; reason: string };

/**
 * Checks that a supplied registry's ACTIVE/REVOKED states agree with the
 * supplied validated lifecycle history. This is a consistency check only:
 * neither input is independently authenticated or made authoritative here.
 */
export function validateRegistryLifecycleConsistency(
  events: KeyLifecycleEvent[],
  registry: TrustedEd25519Key[],
): RegistryLifecycleConsistency {
  const history = validateKeyLifecycleHistory(events);
  if (history.status !== "VALID") {
    return { status: "INVALID_INPUT", reason: "Lifecycle history is invalid" };
  }
  if (!Array.isArray(registry)) {
    return { status: "INVALID_INPUT", reason: "Trusted registry must be an array" };
  }
  const registryById = new Map<string, TrustedEd25519Key>();
  for (const key of registry) {
    if (!key || typeof key.keyId !== "string" || key.keyId.trim().length === 0 ||
        (key.status !== "ACTIVE" && key.status !== "REVOKED")) {
      return { status: "INVALID_INPUT", reason: "Registry key metadata is invalid" };
    }
    if (registryById.has(key.keyId)) {
      return { status: "INCONSISTENT", reason: "Duplicate key ID in registry", keyId: key.keyId };
    }
    registryById.set(key.keyId, key);
  }

  const expected = new Map<string, "ACTIVE" | "REVOKED">();
  for (const keyId of history.activeKeyIds) expected.set(keyId, "ACTIVE");
  for (const keyId of history.revokedKeyIds) expected.set(keyId, "REVOKED");

  for (const [keyId, state] of expected) {
    const registryKey = registryById.get(keyId);
    if (!registryKey) {
      return { status: "INCONSISTENT", reason: "Lifecycle key is missing from registry", keyId };
    }
    if (registryKey.status !== state) {
      return { status: "INCONSISTENT", reason: "Registry status disagrees with lifecycle history", keyId };
    }
  }
  for (const keyId of registryById.keys()) {
    if (!expected.has(keyId)) {
      return { status: "INCONSISTENT", reason: "Registry contains a key absent from lifecycle history", keyId };
    }
  }

  return {
    status: "CONSISTENT",
    activeKeyIds: history.activeKeyIds,
    revokedKeyIds: history.revokedKeyIds,
    registryKeyCount: registry.length,
  };
}
