import { isIP } from "node:net";
import { normalizePublicHttpUrl, PUBLIC_FETCH_LIMITS } from "./url-safety.js";

export type DnsResolutionPolicy =
  | { status: "ALLOW"; addresses: string[] }
  | { status: "BLOCK"; reason: string };

function isPublicIpv4(address: string): boolean {
  if (isIP(address) !== 4) return false;
  const [a, b, c] = address.split(".").map(Number);
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && (b === 0 || b === 168 || b === 88 && c === 99)) return false;
  if (a === 198 && (b === 18 || b === 19 || b === 51 && c === 100)) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

/**
 * Fail-closed DNS policy: every returned address must be public IPv4.
 * IPv6 is deliberately unsupported until a separately audited IPv6 classifier
 * is available. The caller must bind the actual socket to a validated address
 * to prevent DNS rebinding between validation and connection.
 */
export function validateResolvedPublicAddresses(addresses: string[]): DnsResolutionPolicy {
  if (!Array.isArray(addresses) || addresses.length === 0 || addresses.length > 32) {
    return { status: "BLOCK", reason: "DNS answer set is empty or exceeds the address limit" };
  }
  const unique = [...new Set(addresses)];
  if (unique.length !== addresses.length) {
    return { status: "BLOCK", reason: "DNS answer set contains duplicate addresses" };
  }
  if (unique.some(address => !isPublicIpv4(address))) {
    return { status: "BLOCK", reason: "Every DNS answer must be a public IPv4 address" };
  }
  return { status: "ALLOW", addresses: unique };
}

export interface RedirectHop {
  fromUrl: string;
  toUrl: string;
}

export type RedirectPolicyResult =
  | { status: "ALLOW"; normalizedUrl: string }
  | { status: "BLOCK"; reason: string };

/** Enforces same-host redirects, HTTPS non-downgrade, and a bounded hop count. */
export function validatePublicRedirectChain(
  originalUrl: string,
  redirects: RedirectHop[],
): RedirectPolicyResult {
  if (!Array.isArray(redirects) || redirects.length > PUBLIC_FETCH_LIMITS.maxRedirects) {
    return { status: "BLOCK", reason: "Redirect chain exceeds the configured limit" };
  }
  try {
    const original = normalizePublicHttpUrl(originalUrl);
    let current = original;
    for (const hop of redirects) {
      const from = normalizePublicHttpUrl(hop.fromUrl);
      const to = normalizePublicHttpUrl(hop.toUrl);
      if (from.toString() !== current.toString()) {
        return { status: "BLOCK", reason: "Redirect chain does not follow the previous URL" };
      }
      if (to.hostname.toLowerCase() !== original.hostname.toLowerCase()) {
        return { status: "BLOCK", reason: "Cross-host redirects are not allowed" };
      }
      if (current.protocol === "https:" && to.protocol !== "https:") {
        return { status: "BLOCK", reason: "HTTPS downgrade redirects are not allowed" };
      }
      current = to;
    }
    return { status: "ALLOW", normalizedUrl: current.toString() };
  } catch (error) {
    return { status: "BLOCK", reason: error instanceof Error ? error.message : "Invalid redirect chain" };
  }
}

export function validatePublicResponseMetadata(input: {
  statusCode: number;
  contentLength?: number;
  contentType?: string;
  elapsedMs: number;
}): { status: "ALLOW" } | { status: "BLOCK"; reason: string } {
  if (!input || !Number.isInteger(input.statusCode) || input.statusCode < 200 || input.statusCode >= 300) {
    return { status: "BLOCK", reason: "HTTP response status is not acceptable" };
  }
  if (!Number.isFinite(input.elapsedMs) || input.elapsedMs < 0 || input.elapsedMs > PUBLIC_FETCH_LIMITS.timeoutMs) {
    return { status: "BLOCK", reason: "Response exceeded the configured time limit" };
  }
  if (input.contentLength !== undefined &&
      (!Number.isSafeInteger(input.contentLength) || input.contentLength < 0 || input.contentLength > PUBLIC_FETCH_LIMITS.maxBytes)) {
    return { status: "BLOCK", reason: "Response exceeds the configured byte limit" };
  }
  if (input.contentType !== undefined && !/^(text\/html|application\/json|text\/plain)(\s*;|$)/i.test(input.contentType)) {
    return { status: "BLOCK", reason: "Response content type is not permitted" };
  }
  return { status: "ALLOW" };
}
