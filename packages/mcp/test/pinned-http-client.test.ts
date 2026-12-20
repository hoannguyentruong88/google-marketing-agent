import { createServer } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { fetchPinnedPublicPage } from "../src/competitor-intelligence/pinned-http-client.js";
import type { PinnedPublicRequestPlan } from "../src/competitor-intelligence/pinned-transport.js";

const servers: ReturnType<typeof createServer>[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map(server => new Promise<void>(resolve => server.close(() => resolve()))));
});

async function startServer(handler: Parameters<typeof createServer>[0]): Promise<number> {
  const server = createServer(handler);
  servers.push(server);
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Expected TCP address");
  return address.port;
}

function plan(port: number, overrides: Partial<PinnedPublicRequestPlan> = {}): PinnedPublicRequestPlan {
  return {
    url: `http://competitor.example:${port}/page?view=public`,
    hostname: "competitor.example",
    protocol: "http:",
    port,
    connectAddress: "127.0.0.1",
    hostHeader: `competitor.example:${port}`,
    redirectMode: "manual",
    timeoutMs: 1000,
    maxResponseBytes: 1024,
    ...overrides,
  };
}

describe("V1.23 IP-pinned Node HTTP transport", () => {
  it("connects to the pinned address and returns a bounded public response", async () => {
    const port = await startServer((request, response) => {
      expect(request.headers.host).toBe(`competitor.example:${port}`);
      expect(request.url).toBe("/page?view=public");
      response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      response.end("<title>Public competitor page</title>");
    });
    const result = await fetchPinnedPublicPage(plan(port));
    expect(result.status, result.status === "REJECTED" ? result.reason : "Expected a fetched response").toBe("FETCHED");
    if (result.status === "FETCHED") {
      expect(result.response.connectedAddress).toBe("127.0.0.1");
      expect(result.body.toString()).toContain("Public competitor page");
    }
  });

  it("does not follow redirects", async () => {
    const port = await startServer((_request, response) => {
      response.writeHead(302, { location: "/elsewhere", "content-type": "text/plain" });
      response.end("redirect");
    });
    const result = await fetchPinnedPublicPage(plan(port));
    expect(result.status).toBe("REJECTED");
  });

  it("rejects a response exceeding the observed byte limit", async () => {
    const port = await startServer((_request, response) => {
      response.writeHead(200, { "content-type": "text/plain" });
      response.end("x".repeat(2048));
    });
    const result = await fetchPinnedPublicPage(plan(port, { maxResponseBytes: 64 }));
    expect(result.status).toBe("REJECTED");
  });
});
