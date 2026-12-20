import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import type { Server } from "node:net";
import type { TLSSocket } from "node:tls";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { PinnedPublicRequestPlan } from "../src/competitor-intelligence/pinned-transport.js";

// Test-only harness allowing ephemeral loopback HTTP/HTTPS test servers without adding any
// loopback or non-standard-port bypass to production pinned-http-client.ts.
vi.mock("../src/competitor-intelligence/url-safety.js", async () => {
  const actual = await vi.importActual<typeof import("../src/competitor-intelligence/url-safety.js")>(
    "../src/competitor-intelligence/url-safety.js",
  );
  return {
    ...actual,
    normalizePublicHttpUrl: (input: string) => {
      const parsed = new URL(input);
      if ((parsed.hostname === "competitor.example" || parsed.hostname === "wrong.example") && parsed.port) {
        return parsed;
      }
      return actual.normalizePublicHttpUrl(input);
    },
  };
});

vi.mock("../src/competitor-intelligence/network-policy.js", async () => {
  const actual = await vi.importActual<typeof import("../src/competitor-intelligence/network-policy.js")>(
    "../src/competitor-intelligence/network-policy.js",
  );
  return {
    ...actual,
    validateResolvedPublicAddresses: (addresses: string[]) => {
      if (addresses.length === 1 && addresses[0] === "127.0.0.1") {
        return { status: "ALLOW" as const, addresses };
      }
      return actual.validateResolvedPublicAddresses(addresses);
    },
  };
});

import { fetchPinnedPublicPage } from "../src/competitor-intelligence/pinned-http-client.js";

const servers: Server[] = [];
const temporaryDirectories: string[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map(server => new Promise<void>(resolve => server.close(() => resolve()))));
  for (const directory of temporaryDirectories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

async function startServer(handler: Parameters<typeof createServer>[0]): Promise<number> {
  const server = createServer(handler);
  servers.push(server);
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Expected TCP address");
  return address.port;
}

function createTestCertificate(): { key: Buffer; cert: Buffer } {
  const directory = mkdtempSync(join(tmpdir(), "pinned-https-test-"));
  temporaryDirectories.push(directory);
  const keyPath = join(directory, "key.pem");
  const certPath = join(directory, "cert.pem");
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", keyPath, "-out", certPath, "-days", "2",
    "-subj", "/CN=competitor.example",
    "-addext", "subjectAltName=DNS:competitor.example",
  ], { stdio: "ignore" });
  return { key: readFileSync(keyPath), cert: readFileSync(certPath) };
}

async function startHttpsServer(key: Buffer, cert: Buffer): Promise<{ port: number; getSni: () => string | undefined }> {
  let sni: string | undefined;
  const server = createHttpsServer({ key, cert }, (_request, response) => {
    response.writeHead(200, { "content-type": "text/html" });
    response.end("<title>HTTPS public page</title>");
  });
  server.on("secureConnection", socket => { sni = (socket as TLSSocket).servername; });
  servers.push(server);
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Expected TCP address");
  return { port: address.port, getSni: () => sni };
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
    timeoutMs: 3000,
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

  it("verifies HTTPS hostname, sends matching SNI, and connects to the pinned IP", async () => {
    const { key, cert } = createTestCertificate();
    const server = await startHttpsServer(key, cert);
    const requestPlan = plan(server.port, {
      url: `https://competitor.example:${server.port}/secure`,
      hostname: "competitor.example",
      protocol: "https:",
      hostHeader: `competitor.example:${server.port}`,
      tlsServername: "competitor.example",
    });
    const result = await fetchPinnedPublicPage(requestPlan, { ca: cert });
    expect(result.status, result.status === "REJECTED" ? result.reason : "Expected verified HTTPS response").toBe("FETCHED");
    expect(server.getSni()).toBe("competitor.example");
    if (result.status === "FETCHED") {
      expect(result.response.connectedAddress).toBe("127.0.0.1");
      expect(result.response.tlsAuthorized).toBe(true);
    }
  });

  it("rejects a trusted certificate presented for the wrong hostname", async () => {
    const { key, cert } = createTestCertificate();
    const server = await startHttpsServer(key, cert);
    const requestPlan = plan(server.port, {
      url: `https://wrong.example:${server.port}/secure`,
      hostname: "wrong.example",
      protocol: "https:",
      hostHeader: `wrong.example:${server.port}`,
      tlsServername: "wrong.example",
    });
    const result = await fetchPinnedPublicPage(requestPlan, { ca: cert });
    expect(result.status).toBe("REJECTED");
    if (result.status === "REJECTED") expect(result.reason).toMatch(/hostname|certificate|altname/i);
  });
});
