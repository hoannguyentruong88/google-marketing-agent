import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { createServer as createTcpServer, type Server } from "node:net";
import type { TLSSocket } from "node:tls";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createPinnedPublicRequestPlan,
  type PinnedPublicRequestPlan,
} from "../src/competitor-intelligence/pinned-transport.js";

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
  const { port } = await startTrackedServer(handler);
  return port;
}

async function startTrackedServer(
  handler: Parameters<typeof createServer>[0],
): Promise<{ port: number; getTcpConnections: () => number }> {
  let tcpConnections = 0;
  const server = createServer(handler);
  server.on("connection", () => {
    tcpConnections++;
  });
  servers.push(server);
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Expected TCP address");
  return { port: address.port, getTcpConnections: () => tcpConnections };
}

async function startRawTcpListener(): Promise<{ port: number; getTcpConnections: () => number }> {
  let tcpConnections = 0;
  const server = createTcpServer((socket) => {
    socket.destroy();
  });
  server.on("connection", () => {
    tcpConnections++;
  });
  servers.push(server);
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Expected TCP address");
  return { port: address.port, getTcpConnections: () => tcpConnections };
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

  describe("R1: Host header and TLS servername validation before opening network connections", () => {
    it("rejects mismatched hostHeader, mismatched port, missing hostHeader, and hostile hostHeader without opening a TCP connection", async () => {
      let serverHits = 0;
      const { port, getTcpConnections } = await startTrackedServer((_request, response) => {
        serverHits++;
        response.writeHead(200, { "content-type": "text/plain" });
        response.end("should never be reached");
      });

      const invalidCases: Array<[string, PinnedPublicRequestPlan]> = [
        ["host mismatch", plan(port, { hostHeader: `evil.example:${port}` })],
        ["port mismatch (missing port)", plan(port, { hostHeader: "competitor.example" })],
        ["port mismatch (wrong port)", plan(port, { hostHeader: `competitor.example:${port + 1}` })],
        ["missing hostHeader (empty)", plan(port, { hostHeader: "" })],
        ["missing hostHeader (undefined)", plan(port, { hostHeader: undefined as unknown as string })],
        ["malformed hostHeader (CRLF injection)", plan(port, { hostHeader: `competitor.example:${port}\r\nX-Injected: 1` })],
        ["malformed hostHeader (whitespace)", plan(port, { hostHeader: `competitor.example:${port} ` })],
        ["unexpected tlsServername on HTTP plan", plan(port, { tlsServername: "competitor.example" })],
      ];

      for (const [label, badPlan] of invalidCases) {
        const res = await fetchPinnedPublicPage(badPlan);
        expect(res.status, `Expected REJECTED for ${label}`).toBe("REJECTED");
        expect(getTcpConnections(), `Expected 0 TCP connections for ${label}`).toBe(0);
      }

      // Hostile getter throwing during hostHeader inspection
      const throwingPlan = plan(port);
      Object.defineProperty(throwingPlan, "hostHeader", {
        enumerable: true,
        get() {
          throw new Error("hostile hostHeader getter");
        },
      });
      const throwRes = await fetchPinnedPublicPage(throwingPlan);
      expect(throwRes.status).toBe("REJECTED");

      expect(getTcpConnections()).toBe(0);
      expect(serverHits).toBe(0);
    });

    it("rejects HTTPS plans with mismatched, missing, or malformed tlsServername without opening any TCP connection", async () => {
      // Raw TCP listener counts every incoming TCP socket connection BEFORE TLS or HTTP parsing.
      const { port, getTcpConnections } = await startRawTcpListener();

      const httpsBase = (overrides: Partial<PinnedPublicRequestPlan> = {}): PinnedPublicRequestPlan =>
        plan(port, {
          url: `https://competitor.example:${port}/secure`,
          hostname: "competitor.example",
          protocol: "https:",
          hostHeader: `competitor.example:${port}`,
          tlsServername: "competitor.example",
          ...overrides,
        });

      const invalidHttpsCases: Array<[string, PinnedPublicRequestPlan]> = [
        ["TLS SNI mismatch", httpsBase({ tlsServername: "wrong.example" })],
        ["missing TLS SNI (undefined)", httpsBase({ tlsServername: undefined })],
        ["missing TLS SNI (empty)", httpsBase({ tlsServername: "" })],
        ["malformed TLS SNI (CRLF)", httpsBase({ tlsServername: "competitor.example\r\n" })],
        ["malformed TLS SNI (port included)", httpsBase({ tlsServername: `competitor.example:${port}` })],
        ["HTTPS hostHeader port mismatch", httpsBase({ hostHeader: "competitor.example" })],
        ["HTTPS hostHeader host mismatch", httpsBase({ hostHeader: `evil.example:${port}` })],
      ];

      for (const [label, badPlan] of invalidHttpsCases) {
        const res = await fetchPinnedPublicPage(badPlan);
        expect(res.status, `Expected REJECTED for ${label}`).toBe("REJECTED");
        expect(getTcpConnections(), `Expected 0 TCP connections for ${label}`).toBe(0);
      }

      // Hostile getter throwing during tlsServername inspection must also open 0 TCP connections
      const throwingSniPlan = httpsBase();
      Object.defineProperty(throwingSniPlan, "tlsServername", {
        enumerable: true,
        get() {
          throw new Error("hostile tlsServername getter");
        },
      });
      const throwSniRes = await fetchPinnedPublicPage(throwingSniPlan);
      expect(throwSniRes.status).toBe("REJECTED");
      expect(getTcpConnections()).toBe(0);
    });

    it("accepts valid normalized default HTTPS port (443) and uppercase hostname URLs while rejecting unnormalized Host/SNI", async () => {
      // 1. Plan builder normalizes uppercase hostname and explicit default HTTPS port :443
      const created = createPinnedPublicRequestPlan("https://COMPETITOR.EXAMPLE:443/secure?q=1", ["93.184.216.34"]);
      expect(created.status).toBe("READY");
      if (created.status === "READY") {
        expect(created.plan.url).toBe("https://competitor.example/secure?q=1");
        expect(created.plan.hostname).toBe("competitor.example");
        expect(created.plan.port).toBe(443);
        expect(created.plan.hostHeader).toBe("competitor.example");
        expect(created.plan.tlsServername).toBe("competitor.example");
      }

      // 2. Live HTTP fetch accepts an uppercase hostname URL when plan hostname/hostHeader are normalized
      let observedHost: string | undefined;
      const { port, getTcpConnections } = await startTrackedServer((request, response) => {
        observedHost = request.headers.host;
        response.writeHead(200, { "content-type": "text/plain" });
        response.end("normalized uppercase ok");
      });
      const uppercaseHttpPlan = plan(port, {
        url: `http://COMPETITOR.EXAMPLE:${port}/page?view=public`,
        hostname: "competitor.example",
        hostHeader: `competitor.example:${port}`,
      });
      const upperRes = await fetchPinnedPublicPage(uppercaseHttpPlan);
      expect(upperRes.status).toBe("FETCHED");
      expect(getTcpConnections()).toBe(1);
      expect(observedHost).toBe(`competitor.example:${port}`);

      // 3. Default HTTPS port (443) + uppercase URL passes Host/SNI validation (proceeding all the way to connectAddress check)
      const validDefaultHttpsPlan: PinnedPublicRequestPlan = {
        url: "https://COMPETITOR.EXAMPLE:443/secure",
        hostname: "competitor.example",
        protocol: "https:",
        port: 443,
        connectAddress: "10.0.0.1", // Private IPv4 fails strictly AFTER hostHeader & tlsServername pass (zero network I/O)
        hostHeader: "competitor.example",
        tlsServername: "competitor.example",
        redirectMode: "manual",
        timeoutMs: 3000,
        maxResponseBytes: 1024,
      };
      const defaultHttpsRes = await fetchPinnedPublicPage(validDefaultHttpsPlan);
      expect(defaultHttpsRes.status).toBe("REJECTED");
      if (defaultHttpsRes.status === "REJECTED") {
        expect(defaultHttpsRes.reason).toMatch(/Pinned connectAddress is not permitted/i);
      }

      // 4. Unnormalized explicit :443 in hostHeader or uppercase Host/SNI are rejected before connectAddress check
      const explicitDefaultPortHost = await fetchPinnedPublicPage({
        ...validDefaultHttpsPlan,
        hostHeader: "competitor.example:443",
      });
      expect(explicitDefaultPortHost.status).toBe("REJECTED");
      if (explicitDefaultPortHost.status === "REJECTED") {
        expect(explicitDefaultPortHost.reason).toMatch(/hostHeader does not match/i);
      }

      const uppercaseSni = await fetchPinnedPublicPage({
        ...validDefaultHttpsPlan,
        tlsServername: "COMPETITOR.EXAMPLE",
      });
      expect(uppercaseSni.status).toBe("REJECTED");
      if (uppercaseSni.status === "REJECTED") {
        expect(uppercaseSni.reason).toMatch(/tlsServername does not match/i);
      }
    });

    it("snapshots hostHeader once to prevent TOCTOU getter mutation after validation", async () => {
      let observedHost: string | undefined;
      const { port, getTcpConnections } = await startTrackedServer((request, response) => {
        observedHost = request.headers.host;
        response.writeHead(200, { "content-type": "text/plain" });
        response.end("ok");
      });

      let reads = 0;
      const toctouPlan = plan(port);
      Object.defineProperty(toctouPlan, "hostHeader", {
        enumerable: true,
        get() {
          reads++;
          return reads === 1 ? `competitor.example:${port}` : "evil.internal";
        },
      });

      const res = await fetchPinnedPublicPage(toctouPlan);
      expect(res.status).toBe("FETCHED");
      expect(getTcpConnections()).toBe(1);
      expect(reads).toBe(1);
      expect(observedHost).toBe(`competitor.example:${port}`);
    });
  });
});
