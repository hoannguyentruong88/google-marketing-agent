import * as http from "node:http";
import * as https from "node:https";
import { performance } from "node:perf_hooks";
import {
  validatePinnedTransportResponse,
  type PinnedPublicRequestPlan,
  type PinnedTransportResponse,
} from "./pinned-transport.js";
import { validateResolvedPublicAddresses } from "./network-policy.js";
import { normalizePublicHttpUrl, PUBLIC_FETCH_LIMITS } from "./url-safety.js";

function normalizeSocketAddress(address: string | undefined): string {
  if (!address) return "";
  const mapped = /^::ffff:(.+)$/i.exec(address);
  if (!mapped) return address;
  const ipv4 = mapped[1];
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ipv4)) return ipv4;
  const hex = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(ipv4);
  if (!hex) return address;
  const value = (Number.parseInt(hex[1], 16) * 0x10000) + Number.parseInt(hex[2], 16);
  return [value >>> 24, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join(".");
}

export type PinnedFetchResult =
  | { status: "FETCHED"; response: PinnedTransportResponse; body: Buffer }
  | { status: "REJECTED"; reason: string };

/**
 * Performs one bounded request using the already validated DNS address.
 * Redirects are returned as ordinary HTTP responses and are never followed.
 * TLS still verifies the URL hostname; only socket address resolution is pinned.
 */
export interface PinnedFetchTlsOptions {
  /** Explicit trust anchor, primarily for controlled private PKI deployments and integration tests. */
  ca?: string | Buffer;
}

export function fetchPinnedPublicPage(
  plan: PinnedPublicRequestPlan,
  tlsOptions: PinnedFetchTlsOptions = {},
): Promise<PinnedFetchResult> {
  return new Promise((resolve) => {
    let settled = false;
    let deadline: ReturnType<typeof setTimeout> | undefined;
    const finish = (result: PinnedFetchResult) => {
      if (settled) return;
      settled = true;
      if (deadline) clearTimeout(deadline);
      resolve(result);
    };

    let url: URL;
    let validatedPlan: PinnedPublicRequestPlan;
    try {
      if (!plan || typeof plan !== "object") {
        finish({ status: "REJECTED", reason: "Request plan is missing" });
        return;
      }
      // Single-read snapshot of caller-supplied fields to prevent hostile getter TOCTOU.
      const planUrl = plan.url;
      const planHostname = plan.hostname;
      const planProtocol = plan.protocol;
      const planPort = plan.port;
      const planConnectAddress = plan.connectAddress;
      const planHostHeader = plan.hostHeader;
      const planTlsServername = plan.tlsServername;
      const planRedirectMode = plan.redirectMode;
      const planTimeoutMs = plan.timeoutMs;
      const planMaxResponseBytes = plan.maxResponseBytes;

      url = normalizePublicHttpUrl(planUrl);
      const expectedPort = Number(url.port || (url.protocol === "https:" ? 443 : 80));
      if (url.hostname !== planHostname || url.protocol !== planProtocol ||
          expectedPort !== planPort ||
          planRedirectMode !== "manual" ||
          typeof planConnectAddress !== "string" || !planConnectAddress ||
          !Number.isSafeInteger(planTimeoutMs) || planTimeoutMs <= 0 || planTimeoutMs > PUBLIC_FETCH_LIMITS.timeoutMs ||
          !Number.isSafeInteger(planMaxResponseBytes) || planMaxResponseBytes <= 0 || planMaxResponseBytes > PUBLIC_FETCH_LIMITS.maxBytes) {
        finish({ status: "REJECTED", reason: "Request plan is inconsistent or exceeds security limits" });
        return;
      }
      if (typeof planHostHeader !== "string" || planHostHeader.length === 0 || /[\s\x00-\x1f\x7f]/.test(planHostHeader)) {
        finish({ status: "REJECTED", reason: "Request plan hostHeader is missing or malformed" });
        return;
      }
      if (planHostHeader !== url.host) {
        finish({ status: "REJECTED", reason: "Request plan hostHeader does not match normalized URL host" });
        return;
      }
      if (planProtocol === "https:") {
        if (typeof planTlsServername !== "string" || planTlsServername.length === 0) {
          finish({ status: "REJECTED", reason: "Request plan tlsServername is required for HTTPS requests" });
          return;
        }
        if (/[\s\x00-\x1f\x7f]/.test(planTlsServername) || planTlsServername !== url.hostname) {
          finish({ status: "REJECTED", reason: "Request plan tlsServername does not match normalized URL hostname" });
          return;
        }
      } else if (planTlsServername !== undefined) {
        finish({ status: "REJECTED", reason: "Request plan tlsServername is not permitted for HTTP requests" });
        return;
      }
      const dnsCheck = validateResolvedPublicAddresses([planConnectAddress]);
      if (dnsCheck.status !== "ALLOW") {
        finish({ status: "REJECTED", reason: `Pinned connectAddress is not permitted: ${dnsCheck.reason}` });
        return;
      }
      validatedPlan = {
        url: planUrl,
        hostname: planHostname,
        protocol: planProtocol,
        port: planPort,
        connectAddress: planConnectAddress,
        hostHeader: planHostHeader,
        ...(planProtocol === "https:" ? { tlsServername: planTlsServername } : {}),
        redirectMode: "manual",
        timeoutMs: planTimeoutMs,
        maxResponseBytes: planMaxResponseBytes,
      };
    } catch (error) {
      finish({ status: "REJECTED", reason: error instanceof Error ? error.message : "Request plan URL is invalid" });
      return;
    }

    const started = performance.now();
    const transport = validatedPlan.protocol === "https:" ? https : http;
    const request = transport.request({
      protocol: validatedPlan.protocol,
      hostname: validatedPlan.hostname,
      port: validatedPlan.port,
      method: "GET",
      path: url.pathname + url.search,
      headers: { Host: validatedPlan.hostHeader, Accept: "text/html, application/json, text/plain" },
      agent: false,
      ...(validatedPlan.protocol === "https:" ? { servername: validatedPlan.tlsServername!, ...(tlsOptions.ca ? { ca: tlsOptions.ca } : {}) } : {}),
      // Ignore the resolver's hostname lookup and return the validated address.
      lookup: ((_hostname: string, options: number | { family?: number; hints?: number; all?: boolean },
        callback: ((error: NodeJS.ErrnoException | null, address: string, family: number) => void) |
          ((error: NodeJS.ErrnoException | null, addresses: Array<{ address: string; family: number }>) => void)) => {
        if (typeof options === "object" && options.all) {
          (callback as (error: NodeJS.ErrnoException | null, addresses: Array<{ address: string; family: number }>) => void)(
            null, [{ address: validatedPlan.connectAddress, family: 4 }],
          );
        } else {
          (callback as (error: NodeJS.ErrnoException | null, address: string, family: number) => void)(
            null, validatedPlan.connectAddress, 4,
          );
        }
      }) as never,
    }, (incoming) => {
      // Capture peer and TLS state as soon as response headers arrive. Some
      // runtimes clear socket address metadata after the response stream ends.
      const socket = incoming.socket as typeof incoming.socket & {
        remoteAddress?: string;
        authorized?: boolean;
      };
      const connectedAddress = normalizeSocketAddress(socket.remoteAddress);
      const tlsAuthorized = socket.authorized === true;
      const chunks: Buffer[] = [];
      let bodyBytes = 0;
      const rawLength = incoming.headers["content-length"];
      let declaredContentLength: number | undefined;
      if (rawLength !== undefined) {
        if (Array.isArray(rawLength) || !/^\d+$/.test(rawLength)) {
          request.destroy();
          finish({ status: "REJECTED", reason: "Declared Content-Length is malformed" });
          return;
        }
        declaredContentLength = Number(rawLength);
        if (!Number.isSafeInteger(declaredContentLength) || declaredContentLength > validatedPlan.maxResponseBytes) {
          request.destroy();
          finish({ status: "REJECTED", reason: "Declared Content-Length exceeds the configured byte limit" });
          return;
        }
      }
      incoming.on("data", (chunk: Buffer | string) => {
        const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        bodyBytes += buffer.length;
        if (bodyBytes > validatedPlan.maxResponseBytes) {
          request.destroy(new Error("Response body exceeds the configured byte limit"));
          finish({ status: "REJECTED", reason: "Response body exceeds the configured byte limit" });
          return;
        }
        chunks.push(buffer);
      });
      incoming.on("error", (error) => finish({
        status: "REJECTED",
        reason: error.message || "Response stream failed",
      }));
      incoming.on("end", () => {
        if (declaredContentLength !== undefined && declaredContentLength !== bodyBytes) {
          finish({ status: "REJECTED", reason: "Observed body size does not match declared Content-Length" });
          return;
        }
      const response: PinnedTransportResponse = {
          requestedUrl: validatedPlan.url,
          responseUrl: validatedPlan.url,
          connectedAddress,
          statusCode: incoming.statusCode ?? 0,
          elapsedMs: performance.now() - started,
          bodyBytes,
          ...(declaredContentLength === undefined ? {} : { declaredContentLength }),
          ...(typeof incoming.headers["content-type"] === "string"
            ? { contentType: incoming.headers["content-type"] } : {}),
          ...(validatedPlan.protocol === "https:" ? { tlsAuthorized } : {}),
          redirectCount: 0,
        };
        const validation = validatePinnedTransportResponse(validatedPlan, response);
        if (validation.status !== "ACCEPT") {
          finish({ status: "REJECTED", reason: validation.reason });
          return;
        }
        finish({ status: "FETCHED", response, body: Buffer.concat(chunks, bodyBytes) });
      });
    });

    deadline = setTimeout(() => request.destroy(new Error("Request timed out")), validatedPlan.timeoutMs);
    request.setTimeout(validatedPlan.timeoutMs, () => {
      request.destroy(new Error("Request timed out"));
    });
    request.on("error", (error) => finish({
      status: "REJECTED",
      reason: error.message || "Pinned request failed",
    }));
    request.end();
  });
}
