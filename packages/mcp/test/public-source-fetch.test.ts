import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { collectPublicSourcePages } from "../src/competitor-intelligence/public-source-fetch.js";
import type { PinnedPublicRequestPlan } from "../src/competitor-intelligence/pinned-transport.js";

const request = {
  requestId: "fetch-1",
  competitorDomain: "https://competitor.example",
  urls: ["https://competitor.example/", "https://competitor.example/pricing"],
  requestedAt: "2026-12-20T08:00:00.000Z",
  purpose: "landing_page_observation" as const,
};

describe("V1.26 bounded public source fetch orchestration", () => {
  it("resolves public DNS, creates pinned plans, and hashes collected page bytes", async () => {
    const plans: PinnedPublicRequestPlan[] = [];
    const body = Buffer.from("<title>Public page</title>");
    const result = await collectPublicSourcePages(request, {
      resolver: { resolve: async () => ["8.8.8.8"] },
      fetcher: {
        fetch: async plan => {
          plans.push(plan);
          return {
            status: "FETCHED",
            response: {
              requestedUrl: plan.url, responseUrl: plan.url,
              connectedAddress: plan.connectAddress, statusCode: 200,
              elapsedMs: 12, bodyBytes: body.length,
              declaredContentLength: body.length, contentType: "text/html",
              tlsAuthorized: true, redirectCount: 0,
            },
            body,
          };
        },
      },
      now: () => new Date("2026-12-20T08:01:00.000Z"),
    });
    expect(result.status).toBe("COMPLETE");
    expect(plans).toHaveLength(2);
    expect(plans.every(plan => plan.connectAddress === "8.8.8.8")).toBe(true);
    expect(result.observations[0].contentSha256).toBe(createHash("sha256").update(body).digest("hex"));
  });

  it("blocks mixed public and private DNS answers before transport", async () => {
    let fetchCalls = 0;
    const result = await collectPublicSourcePages({ ...request, urls: [request.urls[0]] }, {
      resolver: { resolve: async () => ["8.8.8.8", "127.0.0.1"] },
      fetcher: { fetch: async () => {
        fetchCalls += 1;
        throw new Error("must not fetch");
      } },
    });
    expect(result.status).toBe("REJECTED");
    expect(fetchCalls).toBe(0);
    expect(result.observations[0].status).toBe("blocked");
  });

  it("reports transport failures as unavailable and preserves partial coverage", async () => {
    let calls = 0;
    const result = await collectPublicSourcePages(request, {
      resolver: { resolve: async () => ["1.1.1.1"] },
      fetcher: { fetch: async plan => {
        calls += 1;
        if (calls === 1) return { status: "REJECTED", reason: "timeout" };
        const body = Buffer.from("ok");
        return {
          status: "FETCHED",
          response: {
            requestedUrl: plan.url, responseUrl: plan.url,
            connectedAddress: plan.connectAddress, statusCode: 200,
            elapsedMs: 8, bodyBytes: body.length, contentType: "text/plain",
            tlsAuthorized: true, redirectCount: 0,
          },
          body,
        };
      } },
    });
    expect(result.status).toBe("PARTIAL");
    expect(result.observations.map(item => item.status)).toEqual(["unavailable", "collected"]);
  });
});
