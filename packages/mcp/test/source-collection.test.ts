import { describe, expect, it } from "vitest";
import {
  summarizePublicSourceCollection,
  validatePublicSourceCollectionRequest,
} from "../src/competitor-intelligence/source-collection.js";

describe("V1.18 public source collection contract", () => {
  const request = {
    requestId: "scan-1",
    competitorDomain: "https://example.com",
    urls: ["https://example.com/", "https://example.com/pricing"],
    requestedAt: "2026-12-20T08:00:00.000Z",
    purpose: "landing_page_observation" as const,
  };

  it("accepts bounded same-host public URLs", () => {
    expect(validatePublicSourceCollectionRequest(request))
      .toMatchObject({ status: "VALID", normalizedDomain: "example.com" });
  });

  it("rejects cross-host, duplicate, local and oversized requests", () => {
    expect(validatePublicSourceCollectionRequest({ ...request, urls: ["https://attacker.test/"] }))
      .toMatchObject({ status: "INVALID" });
    expect(validatePublicSourceCollectionRequest({ ...request, urls: [request.urls[0], request.urls[0]] }))
      .toMatchObject({ status: "INVALID" });
    expect(validatePublicSourceCollectionRequest({ ...request, competitorDomain: "http://127.0.0.1" }))
      .toMatchObject({ status: "INVALID" });
    expect(validatePublicSourceCollectionRequest({ ...request, urls: Array(11).fill("https://example.com/") }))
      .toMatchObject({ status: "INVALID" });
  });

  it("summarizes complete and partial collection coverage", () => {
    const complete = summarizePublicSourceCollection("scan-1", [
      { url: "https://example.com/", collectedAt: "2026-12-20T08:01:00.000Z", status: "collected", contentSha256: "a".repeat(64) },
    ]);
    expect(complete.status).toBe("COMPLETE");
    const partial = summarizePublicSourceCollection("scan-1", [
      { url: "https://example.com/", collectedAt: "2026-12-20T08:01:00.000Z", status: "collected" },
      { url: "https://example.com/pricing", collectedAt: "2026-12-20T08:01:00.000Z", status: "unavailable", limitation: "timeout" },
    ]);
    expect(partial).toMatchObject({ status: "PARTIAL", warnings: ["timeout"] });
  });

  it("rejects invalid timestamps, digests and duplicate observations", () => {
    expect(summarizePublicSourceCollection("scan-1", [
      { url: "https://example.com/", collectedAt: "bad", status: "collected" },
    ])).toMatchObject({ status: "REJECTED" });
    expect(summarizePublicSourceCollection("scan-1", [
      { url: "https://example.com/", collectedAt: "2026-12-20T08:01:00.000Z", status: "collected", contentSha256: "bad" },
    ])).toMatchObject({ status: "REJECTED" });
    expect(summarizePublicSourceCollection("scan-1", [
      { url: "https://example.com/", collectedAt: "2026-12-20T08:01:00.000Z", status: "collected" },
      { url: "https://example.com/", collectedAt: "2026-12-20T08:02:00.000Z", status: "unavailable" },
    ])).toMatchObject({ status: "REJECTED" });
  });
});
