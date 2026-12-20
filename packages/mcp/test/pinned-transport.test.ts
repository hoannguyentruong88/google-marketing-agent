import { describe, expect, it } from "vitest";
import {
  createPinnedPublicRequestPlan,
  validatePinnedTransportResponse,
} from "../src/competitor-intelligence/pinned-transport.js";

describe("V1.21 pinned public transport contract", () => {
  it("creates a request plan pinned to a validated public IP", () => {
    const result = createPinnedPublicRequestPlan("https://example.com/path", ["8.8.8.8"]);
    expect(result.status).toBe("READY");
    if (result.status !== "READY") return;
    expect(result.plan).toMatchObject({
      hostname: "example.com",
      connectAddress: "8.8.8.8",
      hostHeader: "example.com",
      tlsServername: "example.com",
      redirectMode: "manual",
      port: 443,
    });
  });

  it("rejects unsafe DNS answers and malformed URLs", () => {
    expect(createPinnedPublicRequestPlan("https://example.com", ["8.8.8.8", "127.0.0.1"]))
      .toMatchObject({ status: "BLOCK" });
    expect(createPinnedPublicRequestPlan("http://127.0.0.1", ["8.8.8.8"]))
      .toMatchObject({ status: "BLOCK" });
  });

  it("accepts only a response from the exact pinned socket peer", () => {
    const result = createPinnedPublicRequestPlan("https://example.com/", ["8.8.8.8"]);
    if (result.status !== "READY") throw new Error("Expected valid request plan");
    const response = {
      requestedUrl: result.plan.url,
      responseUrl: result.plan.url,
      connectedAddress: "8.8.8.8",
      statusCode: 200,
      elapsedMs: 100,
      bodyBytes: 1024,
      contentType: "text/html",
      tlsAuthorized: true,
      redirectCount: 0,
    };
    expect(validatePinnedTransportResponse(result.plan, response)).toMatchObject({ status: "ACCEPT" });
    expect(validatePinnedTransportResponse(result.plan, { ...response, connectedAddress: "1.1.1.1" }))
      .toMatchObject({ status: "REJECT" });
  });

  it("rejects automatic redirects, TLS failures, oversized bodies and non-2xx status", () => {
    const result = createPinnedPublicRequestPlan("https://example.com/", ["8.8.8.8"]);
    if (result.status !== "READY") throw new Error("Expected valid request plan");
    const response = {
      requestedUrl: result.plan.url,
      responseUrl: result.plan.url,
      connectedAddress: "8.8.8.8",
      statusCode: 200,
      elapsedMs: 100,
      bodyBytes: 1024,
      contentType: "text/html",
      tlsAuthorized: true,
      redirectCount: 0,
    };
    expect(validatePinnedTransportResponse(result.plan, { ...response, redirectCount: 1 }))
      .toMatchObject({ status: "REJECT" });
    expect(validatePinnedTransportResponse(result.plan, { ...response, tlsAuthorized: false }))
      .toMatchObject({ status: "REJECT" });
    expect(validatePinnedTransportResponse(result.plan, { ...response, bodyBytes: 2_000_000 }))
      .toMatchObject({ status: "REJECT" });
    expect(validatePinnedTransportResponse(result.plan, { ...response, statusCode: 304 }))
      .toMatchObject({ status: "REJECT" });
    expect(validatePinnedTransportResponse(result.plan, { ...response, contentType: undefined }))
      .toMatchObject({ status: "REJECT" });
    expect(validatePinnedTransportResponse(result.plan, { ...response, declaredContentLength: 2_000_000 }))
      .toMatchObject({ status: "REJECT" });
    expect(validatePinnedTransportResponse(result.plan, { ...response, declaredContentLength: 1023 }))
      .toMatchObject({ status: "REJECT" });
    expect(validatePinnedTransportResponse(result.plan, { ...response, responseUrl: "https://other.example/" }))
      .toMatchObject({ status: "REJECT" });
    expect(validatePinnedTransportResponse(result.plan, { ...response, elapsedMs: 9000 }))
      .toMatchObject({ status: "REJECT" });
    expect(validatePinnedTransportResponse(result.plan, { ...response, contentType: "image/png" }))
      .toMatchObject({ status: "REJECT" });
  });
});
