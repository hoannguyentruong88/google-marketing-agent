import { isIP } from "node:net";
import { normalizePublicHttpUrl, PUBLIC_FETCH_LIMITS } from "./url-safety.js";
import { validatePublicResponseMetadata, validateResolvedPublicAddresses } from "./network-policy.js";

export interface PinnedPublicRequestPlan {
  url: string;
  hostname: string;
  protocol: "http:" | "https:";
  port: number;
  connectAddress: string;
  hostHeader: string;
  tlsServername?: string;
  redirectMode: "manual";
  timeoutMs: number;
  maxResponseBytes: number;
}

export type PinnedRequestPlanResult =
  | { status: "READY"; plan: PinnedPublicRequestPlan }
  | { status: "BLOCK"; reason: string };

/**
 * Builds an adapter-neutral request plan. A transport MUST connect its socket
 * to connectAddress (not resolve hostname again), preserve hostname for Host
 * and TLS SNI/certificate validation, and disable automatic redirects.
 */
export function createPinnedPublicRequestPlan(
  rawUrl: string,
  resolvedAddresses: string[],
): PinnedRequestPlanResult {
  try {
    const url = normalizePublicHttpUrl(rawUrl);
    const dns = validateResolvedPublicAddresses(resolvedAddresses);
    if (dns.status !== "ALLOW") return dns;
    const port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80;
    return {
      status: "READY",
      plan: {
        url: url.toString(),
        hostname: url.hostname,
        protocol: url.protocol as "http:" | "https:",
        port,
        connectAddress: dns.addresses[0],
        hostHeader: url.host,
        ...(url.protocol === "https:" ? { tlsServername: url.hostname } : {}),
        redirectMode: "manual",
        timeoutMs: PUBLIC_FETCH_LIMITS.timeoutMs,
        maxResponseBytes: PUBLIC_FETCH_LIMITS.maxBytes,
      },
    };
  } catch (error) {
    return { status: "BLOCK", reason: error instanceof Error ? error.message : "Unable to create pinned request plan" };
  }
}

export interface PinnedTransportResponse {
  requestedUrl: string;
  responseUrl: string;
  connectedAddress: string;
  statusCode: number;
  elapsedMs: number;
  bodyBytes: number;
  declaredContentLength?: number;
  contentType?: string;
  tlsAuthorized?: boolean;
  redirectCount: number;
}

export type PinnedTransportValidation =
  | { status: "ACCEPT"; bodyBytes: number }
  | { status: "REJECT"; reason: string };

/**
 * Validates transport-reported facts. This does not itself open a socket or
 * prove that an adapter reported honestly; production adapters require
 * integration tests proving socket pinning and TLS hostname verification.
 */
export function validatePinnedTransportResponse(
  plan: PinnedPublicRequestPlan,
  response: PinnedTransportResponse,
): PinnedTransportValidation {
  if (!plan || !response || typeof response !== "object") {
    return { status: "REJECT", reason: "Transport response metadata is missing" };
  }
  if (response.requestedUrl !== plan.url || response.responseUrl !== plan.url) {
    return { status: "REJECT", reason: "Transport changed the URL or followed a redirect automatically" };
  }
  if (isIP(response.connectedAddress) !== 4 || response.connectedAddress !== plan.connectAddress) {
    return { status: "REJECT", reason: "Socket peer does not match the DNS-pinned address" };
  }
  const peerPolicy = validateResolvedPublicAddresses([response.connectedAddress]);
  if (peerPolicy.status !== "ALLOW") {
    return { status: "REJECT", reason: `Socket peer address is not permitted: ${peerPolicy.reason}` };
  }
  if (plan.protocol === "https:" && response.tlsAuthorized !== true) {
    return { status: "REJECT", reason: "TLS certificate was not authorized for the requested hostname" };
  }
  if (!Number.isSafeInteger(response.redirectCount) || response.redirectCount !== 0) {
    return { status: "REJECT", reason: "Transport must not follow redirects automatically" };
  }
  if (!Number.isSafeInteger(response.bodyBytes) || response.bodyBytes < 0 ||
      response.bodyBytes > plan.maxResponseBytes) {
    return { status: "REJECT", reason: "Response body exceeds the configured byte limit" };
  }
  if (response.contentType === undefined || response.contentType.trim().length === 0) {
    return { status: "REJECT", reason: "A permitted response content type is required" };
  }
  if (response.declaredContentLength !== undefined &&
      (!Number.isSafeInteger(response.declaredContentLength) || response.declaredContentLength < 0 ||
       response.declaredContentLength > plan.maxResponseBytes)) {
    return { status: "REJECT", reason: "Declared response length is invalid or exceeds the configured byte limit" };
  }
  if (response.declaredContentLength !== undefined && response.declaredContentLength !== response.bodyBytes) {
    return { status: "REJECT", reason: "Observed body size does not match declared Content-Length" };
  }
  const metadata = validatePublicResponseMetadata({
    statusCode: response.statusCode,
    elapsedMs: response.elapsedMs,
    contentLength: response.bodyBytes,
    contentType: response.contentType,
  });
  return metadata.status === "ALLOW"
    ? { status: "ACCEPT", bodyBytes: response.bodyBytes }
    : { status: "REJECT", reason: metadata.reason };
}
