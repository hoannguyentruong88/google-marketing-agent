import { describe, it, expect, vi, afterEach } from "vitest";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { generateKeyPairSync } from "node:crypto";
import { PassThrough } from "node:stream";
import { z } from "zod";
import { formatError } from "../src/core/errors.js";
import { defineTool, sanitizeToolResult, text } from "../src/core/tool.js";
import { AccountStore } from "../src/core/context.js";
import { appendChange, listChanges, sanitizeChangeEntry } from "../src/core/changelog.js";
import { readSnapshot, rollbackOps, snapshotQueries } from "../src/core/snapshot.js";
import { renderDoctor, runDoctor, type Probes } from "../src/core/doctor.js";
import { formatTransportDiagnostic } from "../src/index.js";
import { accountsCommand } from "../src/cli/accounts.js";
import { initCommand, readSecretFromStream, type InitDeps, type SecretInputStream } from "../src/cli/init.js";
import { formatOAuthDiagnosticUrl, signIn } from "../src/cli/oauth.js";
import { call as cliCall } from "../src/cli.js";
import { registerChangesList } from "../src/accounts/changes.js";
import { registerAccountTools } from "../src/accounts/tools.js";
import { findingsToCsv, renderMarkdownReport } from "../src/competitor-intelligence/report.js";
import { computeEvidenceRecordSha256, computeEvidenceSetSha256 } from "../src/competitor-intelligence/integrity.js";
import type { EvidenceFinding, ResearchRun } from "../src/competitor-intelligence/types.js";
import { buildExecutiveIntelligenceReport } from "../src/competitor-intelligence/structured-report.js";
import {
  exportExecutiveMarkdown,
  exportRecommendationsToCsv,
  exportReportAsCanonicalJson,
  exportReportAsNdjson,
} from "../src/competitor-intelligence/report-exports.js";

// Synthetic test secrets (never real credentials).
const FAKE_ACCESS = "ya29.a0AfB_byIntegrationToken0123456789abcd";
const FAKE_REFRESH = "1//0e9IntegrationRefresh0123456789abcdefgh";
const FAKE_API_KEY = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe";
const FAKE_CLIENT_SECRET = "GOCSPX-IntegrationSecret0123456789";
const FAKE_BEARER = "tok_integrationBearer0123456789abcdef";

const { publicKey: ED25519_PUBLIC_PEM, privateKey: ED25519_PRIVATE_PEM } = generateKeyPairSync("ed25519", {
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const ALL_SECRETS = [FAKE_ACCESS, FAKE_REFRESH, FAKE_API_KEY, FAKE_CLIENT_SECRET, FAKE_BEARER];

const tempDirs: string[] = [];
const origConfigEnv = process.env.GOOGLE_MARKETING_AGENT_CONFIG;

function withTempConfigDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "gma-p312-"));
  tempDirs.push(dir);
  process.env.GOOGLE_MARKETING_AGENT_CONFIG = join(dir, "accounts.json");
  return dir;
}

function fakeMcpServer() {
  const tools: Record<string, { shape: z.ZodRawShape; handler: (args: any) => Promise<any> }> = {};
  return {
    tools,
    server: {
      tool: (name: string, _desc: string, shape: z.ZodRawShape, handler: (args: any) => Promise<any>) => {
        tools[name] = { shape, handler };
      },
    } as any,
  };
}

function assertNoSecrets(output: string): void {
  for (const s of ALL_SECRETS) {
    expect(output).not.toContain(s);
  }
  expect(output).not.toContain("PRIVATE KEY-----");
}

afterEach(() => {
  vi.restoreAllMocks();
  if (origConfigEnv === undefined) delete process.env.GOOGLE_MARKETING_AGENT_CONFIG;
  else process.env.GOOGLE_MARKETING_AGENT_CONFIG = origConfigEnv;
  while (tempDirs.length) {
    const d = tempDirs.pop()!;
    try {
      rmSync(d, { recursive: true, force: true });
    } catch {
      // ignore cleanup failures on Windows
    }
  }
});

describe("P3.1.2 Centralized Secret Redaction Production Integration", () => {
  describe("Workstream A1 — formatError()", () => {
    it("redacts OAuth tokens, API keys, client secrets, Bearer headers, nested SDK errors, and hostile getters", () => {
      const nestedCause = new Error(`OAuth token refresh failed: ${FAKE_REFRESH} | Authorization: Bearer ${FAKE_BEARER}`);
      const err = new Error(
        `Request to https://ads.example.com/v1?key=${FAKE_API_KEY}&next=https://app.example.com/cb?code=cb123#access_token=${FAKE_ACCESS} failed`,
        { cause: nestedCause },
      );

      const formatted = formatError(err);
      assertNoSecrets(formatted);
      expect(formatted).not.toContain("cb123");
      expect(formatted).toContain("key=[REDACTED:URL_PARAM]");
      expect(formatted).toContain("access_token=[REDACTED:URL_FRAGMENT_PARAM]");
      expect(formatted).toContain("[REDACTED:GOOGLE_REFRESH_TOKEN]");
      expect(formatted).toContain("[REDACTED:AUTH_HEADER]");

      // Nested SDK error object carrying config/headers/raw body
      let configTouched = false;
      const sdkErr = {
        get config() {
          configTouched = true;
          return { headers: { Authorization: `Bearer ${FAKE_ACCESS}` }, data: { client_secret: FAKE_CLIENT_SECRET } };
        },
        response: { status: 401, data: { error: "invalid_grant", error_description: `Bad token ${FAKE_REFRESH}` } },
      };
      const sdkFormatted = formatError(sdkErr);
      expect(configTouched).toBe(false);
      assertNoSecrets(sdkFormatted);
      expect(sdkFormatted).toBe("invalid_grant: Bad token [REDACTED:GOOGLE_REFRESH_TOKEN]");

      // Throwing getter fails closed
      const throwingErr = {
        get message() {
          throw new Error(`Leaked ${FAKE_CLIENT_SECRET}`);
        },
      };
      const throwingFormatted = formatError(throwingErr);
      expect(throwingFormatted).toBe("[REDACTED:ERROR_SANITIZATION_FAILED]");
      assertNoSecrets(throwingFormatted);
    });
  });

  describe("Workstream A2 — defineTool() and MCP response output", () => {
    it("sanitizes outgoing JSON, text, GTM HTML, structuredContent, and thrown errors while preserving benign data", async () => {
      const { server, tools } = fakeMcpServer();
      const store = new AccountStore({ config: { accounts: {} }, credentials: undefined });
      const tool = defineTool(server, store);

      // 1. JSON tool output with secrets + benign marketing/crypto fields
      tool(
        "json_probe",
        "probe",
        {},
        async () =>
          text(
            JSON.stringify(
              {
                keyword: "running shoes",
                tokenCount: 420,
                publicKeyPem: ED25519_PUBLIC_PEM,
                client_secret: FAKE_CLIENT_SECRET,
                gtmHtml: `<script>fetch("https://hook.example/?api_key=${FAKE_API_KEY}", { headers: { Authorization: "Bearer ${FAKE_ACCESS}" } })</script>`,
                privateKey: ED25519_PRIVATE_PEM,
              },
              null,
              2,
            ),
          ),
        { noAccount: true },
      );

      // 2. Benign response preserved byte-for-byte
      const benignJson = JSON.stringify({ keyword: "trail shoes", maxTokens: 4096, digest: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" });
      tool("benign_probe", "probe", {}, async () => text(benignJson), { noAccount: true });

      // 3. Thrown error path
      tool(
        "error_probe",
        "probe",
        {},
        async () => {
          throw new Error(`Upstream denied: ${FAKE_ACCESS} & client_secret=${FAKE_CLIENT_SECRET}`);
        },
        { noAccount: true },
      );

      // 4. Structured content + Unicode/escaped secret
      tool(
        "structured_probe",
        "probe",
        {},
        async () => ({
          content: [{ type: "text", text: `Giảm giá 50%25 — ya29.\u200Ba0AfB_byIntegrationToken0123456789abcd` }],
          structuredContent: { refresh_token: FAKE_REFRESH, campaign: "Spring Sale" },
        }),
        { noAccount: true },
      );

      const rJson = await tools.json_probe.handler({});
      assertNoSecrets(rJson.content[0].text);
      const parsed = JSON.parse(rJson.content[0].text);
      expect(parsed.keyword).toBe("running shoes");
      expect(parsed.tokenCount).toBe(420);
      expect(parsed.publicKeyPem).toBe(ED25519_PUBLIC_PEM);
      expect(parsed.client_secret).toBe("[REDACTED:KEY:clientsecret]");
      expect(parsed.privateKey).toBe("[REDACTED:KEY:privatekey]");

      const rBenign = await tools.benign_probe.handler({});
      expect(rBenign.content[0].text).toBe(benignJson);

      const rErr = await tools.error_probe.handler({});
      assertNoSecrets(rErr.content[0].text);
      expect(rErr.content[0].text).toContain("ERROR:");
      expect(rErr.content[0].text).toContain("[REDACTED:GOOGLE_ACCESS_TOKEN]");

      const rStruct = await tools.structured_probe.handler({});
      assertNoSecrets(rStruct.content[0].text);
      assertNoSecrets(JSON.stringify(rStruct.structuredContent));
      expect(rStruct.structuredContent.campaign).toBe("Spring Sale");
      expect(rStruct.structuredContent.refresh_token).toBe("[REDACTED:KEY:refreshtoken]");

      // Malformed / throwing tool result fails closed
      const hostileResult = {
        get content() {
          throw new Error(`Hostile ${FAKE_CLIENT_SECRET}`);
        },
      } as any;
      const safeHostile = sanitizeToolResult(hostileResult);
      expect(safeHostile.content[0].text).toBe("[REDACTED:SANITIZATION_ERROR]");
      assertNoSecrets(safeHostile.content[0].text);
    });
  });

  describe("Workstream A3 & A4 — CLI Output, Doctor, Accounts, and MCP Transport Diagnostics", () => {
    it("sanitizes doctor output, CLI unknown tool errors, accounts output, and MCP transport diagnostics", async () => {
      // Doctor probe throwing a secret-bearing SDK error
      const probes: Probes = {
        credentials: () => ({ clientId: "cid", clientSecret: FAKE_CLIENT_SECRET, refreshToken: FAKE_REFRESH }),
        config: () => ({ default: "acme", accounts: { acme: { customerId: "1234567890", currency: "USD", timezone: "UTC" } } }),
        listAccessible: async () => {
          throw {
            response: {
              data: {
                error: "invalid_grant",
                error_description: `Revoked ${FAKE_REFRESH} for key=${FAKE_API_KEY}`,
              },
            },
          };
        },
        adsRead: async () => {},
        keywordPlanner: async () => {},
        ga4: async () => {},
        ga4Admin: async () => {},
        gsc: async () => {},
        gtm: async () => {},
      };
      const lines = await runDoctor(probes);
      const rendered = renderDoctor(lines);
      assertNoSecrets(rendered);
      expect(rendered).toContain("invalid_grant:");
      expect(rendered).toContain("[REDACTED:GOOGLE_REFRESH_TOKEN]");

      // CLI unknown tool containing pasted secret
      const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
      const store = new AccountStore({ config: { accounts: {} }, credentials: undefined });
      const code = await cliCall(FAKE_ACCESS, "missing.json", store);
      expect(code).toBe(1);
      const errOut = errSpy.mock.calls.map((c) => c.join(" ")).join("\n");
      assertNoSecrets(errOut);
      expect(errOut).toContain("[REDACTED:GOOGLE_ACCESS_TOKEN]");

      // accountsCommand printing a profile field set with a secret URL
      withTempConfigDir();
      const { saveConfig } = await import("../src/core/config.js");
      saveConfig({ default: "acme", accounts: { acme: { customerId: "1234567890", currency: "USD", timezone: "UTC" } } });
      const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
      const accCode = await accountsCommand([
        "set",
        "acme",
        "brand.logo",
        `https://cdn.example.com/logo.png?api_key=${FAKE_API_KEY}#access_token=${FAKE_ACCESS}`,
      ]);
      expect(accCode).toBe(0);
      const accOut = logSpy.mock.calls.map((c) => c.join(" ")).join("\n");
      assertNoSecrets(accOut);
      expect(accOut).toContain("api_key=[REDACTED:URL_PARAM]");
      expect(accOut).toContain("access_token=[REDACTED:URL_FRAGMENT_PARAM]");

      // MCP transport / startup diagnostic formatter (A4)
      const diag = formatTransportDiagnostic(
        "MCP transport error",
        new Error(`Broken pipe with Authorization: Bearer ${FAKE_BEARER}`),
      );
      assertNoSecrets(diag);
      expect(diag).toBe("MCP transport error: Broken pipe with [REDACTED:AUTH_HEADER]");
    });
  });

  describe("Workstream B1, B2 & B3 — Changelog, Snapshot, Rollback Guard, and Cross-Boundary Flow", () => {
    it("sanitizes changelog entries on disk, preserves binary <N bytes> & audit metadata, and blocks rollback of redacted fields", async () => {
      const dir = withTempConfigDir();

      // 1. GTM change with parameter [{ key: "api_secret", value: "..." }] + Custom HTML secret
      const gtmEntry = appendChange("acme", {
        product: "gtm",
        tool: "gtm_upsert",
        summary: `Upsert webhook tag https://hook.example/?key=${FAKE_API_KEY}`,
        result: {
          name: "Webhook Tag",
          parameter: [
            { type: "template", key: "measurementId", value: "G-12345678" },
            { type: "template", key: "api_secret", value: "gtm_raw_secret_987654" },
            { type: "template", key: "html", value: `<script>const t="${FAKE_ACCESS}";</script>` },
          ],
        },
        imageBytes: Buffer.from("fake-image-payload"),
      });

      const rawJsonl = readFileSync(join(dir, "changes", "acme.jsonl"), "utf8");
      assertNoSecrets(rawJsonl);
      expect(rawJsonl).not.toContain("gtm_raw_secret_987654");
      expect(rawJsonl).toContain("G-12345678");
      expect(rawJsonl).toContain("<18 bytes>");
      expect(gtmEntry.id).toHaveLength(8);
      expect(gtmEntry.at).toMatch(/^\d{4}-\d{2}-\d{2}T/);

      // 2. Hostile / oversized changelog payload still writes a valid fallback audit event (never silently discarded)
      const hostilePayload = new Proxy(
        {},
        {
          ownKeys() {
            throw new Error(`Hostile ${FAKE_CLIENT_SECRET}`);
          },
        },
      );
      const fallback = sanitizeChangeEntry({
        id: "12345678",
        at: "2026-12-20T00:00:00.000Z",
        account: "acme",
        product: "ads",
        tool: "ads_update",
        summary: "ok",
        extra: hostilePayload,
      });
      assertNoSecrets(JSON.stringify(fallback));
      expect(fallback.id).toBe("12345678");
      expect(fallback.extra).toBe("[REDACTED:SANITIZATION_ERROR]");

      // 3. Snapshot sanitization + rollback safety guard (never send [REDACTED:...] to Google Ads!)
      const ops = [
        {
          entity: "campaign",
          operation: "update" as const,
          resource: {
            resource_name: "customers/1/campaigns/5",
            name: "New Name",
            status: "PAUSED",
          },
        },
      ];
      const [q] = snapshotQueries(ops);
      const snap = readSnapshot(
        { campaign: { name: `Old Name ${FAKE_ACCESS}`, status: "ENABLED" } },
        q,
      );
      assertNoSecrets(JSON.stringify(snap));
      expect(snap.values.name).toBe("Old Name [REDACTED:GOOGLE_ACCESS_TOKEN]");
      expect(snap.values.status).toBe("ENABLED");

      const adsEntry = appendChange("acme", {
        product: "ads",
        tool: "ads_update",
        summary: `Update campaign ${FAKE_CLIENT_SECRET}`,
        ops,
        before: [snap],
      });

      const plan = rollbackOps(adsEntry);
      // Non-redacted field (`status`) still rolls back cleanly; redacted field (`name`) is skipped, NEVER sent to Ads!
      expect(plan.ops).toEqual([
        {
          entity: "campaign",
          operation: "update",
          resource: { resource_name: "customers/1/campaigns/5", status: "ENABLED" },
        },
      ]);
      expect(plan.skipped).toContain(
        "customers/1/campaigns/5 name (redacted in changelog; cannot revert automatically) not reverted",
      );
      expect(JSON.stringify(plan.ops)).not.toContain("[REDACTED:");

      // When ALL fields of a snapshot are redacted, zero empty update ops are emitted!
      const allRedactedPlan = rollbackOps({
        id: "allred01",
        at: "2026-12-20T00:00:00.000Z",
        account: "acme",
        product: "ads",
        tool: "ads_update",
        summary: "all redacted",
        before: [
          {
            entity: "campaign",
            resource_name: "customers/1/campaigns/5",
            values: { name: "[REDACTED:GOOGLE_ACCESS_TOKEN]" },
          },
        ],
      });
      expect(allRedactedPlan.ops).toEqual([]);
      expect(allRedactedPlan.skipped).toHaveLength(1);

      // 4. Cross-boundary: persisted changelog -> listChanges -> changes_list MCP tool (defineTool)
      const { server, tools } = fakeMcpServer();
      const store = new AccountStore({
        config: { default: "acme", accounts: { acme: { customerId: "1234567890", currency: "USD", timezone: "UTC" } } },
        credentials: undefined,
      });
      registerChangesList(defineTool(server, store));
      const changesOut = await tools.changes_list.handler({ limit: 10 });
      assertNoSecrets(changesOut.content[0].text);
      expect(listChanges("acme").length).toBeGreaterThanOrEqual(2);
    });
  });

  describe("Workstream B4 — report-exports.ts (Canonical JSON, NDJSON, CSV, Markdown)", () => {
    it("sanitizes secret-bearing report exports across all 4 formats while preserving clean report digests bit-for-bit", () => {
      const baseInput = {
        runId: "p312-export-test",
        generatedAt: "2026-12-20T12:00:00.000Z",
        referenceTime: "2026-12-20T12:00:00.000Z",
        competitors: [{ domain: "rival.example", label: "Rival" }],
        findings: [
          {
            id: "f-clean-1",
            category: "landing_page",
            claim: "Rival highlights SOC 2 compliance on public demo page.",
            sourcePlane: "PUBLIC_COMPETITOR" as const,
            evidenceClass: "PUBLIC_OBSERVATION" as const,
            sourceName: "Public page snapshot",
            sourceUrl: "https://rival.example/demo?utm_source=google",
            observedAt: "2026-12-20T09:00:00+00:00",
            scope: "competitor" as const,
            confidence: "medium" as const,
            provenance: {
              sourceRecordId: "snap-1",
              sourceType: "public_page" as const,
              collectedAt: "2026-12-20T09:05:00+00:00",
              coverageStatus: "complete" as const,
            },
            limitations: ["Public page observation only."],
          },
        ],
      };

      // Clean report: zero redaction, no redactionApplied flag, canonical JSON untouched
      const cleanReport = buildExecutiveIntelligenceReport(baseInput);
      const cleanJson = exportReportAsCanonicalJson(cleanReport);
      const cleanParsed = JSON.parse(cleanJson);
      expect(cleanParsed.redactionApplied).toBeUndefined();
      expect(cleanParsed.reportSha256).toBe(cleanReport.reportSha256);

      // Secret-bearing report (e.g. token pasted into warning / recommendation / finding claim)
      const dirtyReport = buildExecutiveIntelligenceReport({
        ...baseInput,
        warnings: [`Debug warning: Authorization: Bearer ${FAKE_BEARER} & key=${FAKE_API_KEY}`],
        findings: [
          {
            ...baseInput.findings[0],
            id: "f-dirty-1",
            claim: `Observed tag calling https://api.rival.example/?api_key=${FAKE_API_KEY}#access_token=${FAKE_ACCESS}`,
            limitations: [`Note client_secret=${FAKE_CLIENT_SECRET}`],
          },
        ],
      });

      const dirtyJson = exportReportAsCanonicalJson(dirtyReport);
      assertNoSecrets(dirtyJson);
      const dirtyParsed = JSON.parse(dirtyJson);
      expect(dirtyParsed.redactionApplied).toBe(true);
      expect(dirtyParsed.originalReportSha256).toBe(dirtyReport.reportSha256);
      expect(dirtyParsed.sanitizedExportSha256).toMatch(/^[a-f0-9]{64}$/);
      expect(dirtyParsed.integrityNote).toContain("Export was redacted");

      const dirtyNdjson = exportReportAsNdjson(dirtyReport);
      assertNoSecrets(dirtyNdjson);
      const firstLine = JSON.parse(dirtyNdjson.split("\n")[0]);
      expect(firstLine.redactionApplied).toBe(true);

      const dirtyMd = exportExecutiveMarkdown(dirtyReport);
      assertNoSecrets(dirtyMd);
      expect(dirtyMd).toContain("Export was redacted");

      const dirtyCsv = exportRecommendationsToCsv([
        {
          id: "rec-1",
          channel: "google_ads",
          priorityTier: "P1",
          classification: "HYPOTHESIS_EXPERIMENT",
          title: `=CMD|${FAKE_ACCESS}`,
          action: `Fix URL https://example.com/?client_secret=${FAKE_CLIENT_SECRET}`,
          confidence: "low",
          evidenceIds: ["f-dirty-1"],
          sourceReferences: [`https://example.com/?key=${FAKE_API_KEY}`],
          validationStep: `Verify refresh ${FAKE_REFRESH}`,
          limitations: ["Hypothesis only."],
        },
      ]);
      assertNoSecrets(dirtyCsv);
      // CSV formula neutralization STILL holds after redaction!
      expect(dirtyCsv).toContain("'=CMD|[REDACTED:GOOGLE_ACCESS_TOKEN]");
    });
  });

  describe("AUD-01 — OAuth Diagnostic URL Separation & Hidden Client Secret Input", () => {
    it("formatOAuthDiagnosticUrl redacts state, code, code_challenge, client_id, tokens, and fails closed on malformed URLs", () => {
      const rawAuthUrl =
        `https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=consent&scope=ads&state=state_secret_abc123&code_challenge=pkce_challenge_xyz789&code_challenge_method=S256&response_type=code&client_id=12345-secretclient.apps.googleusercontent.com&redirect_uri=http%3A%2F%2F127.0.0.1%3A54321#access_token=${FAKE_ACCESS}`;

      const diagnostic = formatOAuthDiagnosticUrl(rawAuthUrl);
      expect(diagnostic).toContain("https://accounts.google.com/o/oauth2/v2/auth?");
      expect(diagnostic).toContain("access_type=offline");
      expect(diagnostic).toContain("state=[REDACTED:URL_PARAM]");
      expect(diagnostic).toContain("code_challenge=[REDACTED:URL_PARAM]");
      expect(diagnostic).toContain("client_id=[REDACTED:URL_PARAM]");
      expect(diagnostic).toContain("access_token=[REDACTED:URL_FRAGMENT_PARAM]");
      expect(diagnostic).not.toContain("state_secret_abc123");
      expect(diagnostic).not.toContain("pkce_challenge_xyz789");
      expect(diagnostic).not.toContain("12345-secretclient.apps.googleusercontent.com");
      assertNoSecrets(diagnostic);

      // Idempotent if called again
      expect(formatOAuthDiagnosticUrl(diagnostic)).toBe(diagnostic);

      // Malformed URL fails closed
      expect(formatOAuthDiagnosticUrl("not a valid url with secret=123")).toBe("[REDACTED:MALFORMED_URL]");
    });

    it("signIn passes the exact unmodified launchUrl to openBrowser while logging only the sanitized diagnosticUrl", async () => {
      let launchedUrl = "";
      const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

      await expect(
        signIn("my-desktop-client-id.apps.googleusercontent.com", FAKE_CLIENT_SECRET, 40, (u) => {
          launchedUrl = u;
        }),
      ).rejects.toThrow(/timed out/);

      const parsedLaunch = new URL(launchedUrl);
      const actualState = parsedLaunch.searchParams.get("state")!;
      const actualChallenge = parsedLaunch.searchParams.get("code_challenge")!;
      expect(actualState).toMatch(/^[a-f0-9]{32}$/);
      expect(actualChallenge.length).toBeGreaterThan(20);
      expect(parsedLaunch.searchParams.get("client_id")).toBe("my-desktop-client-id.apps.googleusercontent.com");

      const consoleOutput = logSpy.mock.calls.map((c) => c.join(" ")).join("\n");
      expect(consoleOutput).toContain("https://accounts.google.com/o/oauth2/v2/auth");
      expect(consoleOutput).toContain("state=[REDACTED:URL_PARAM]");
      expect(consoleOutput).toContain("code_challenge=[REDACTED:URL_PARAM]");
      expect(consoleOutput).toContain("client_id=[REDACTED:URL_PARAM]");
      expect(consoleOutput).not.toContain(actualState);
      expect(consoleOutput).not.toContain(actualChallenge);
      expect(consoleOutput).not.toContain("my-desktop-client-id.apps.googleusercontent.com");
      assertNoSecrets(consoleOutput);
    });

    it("readSecretFromStream hides typed characters, supports Windows CRLF & backspace, restores raw mode on error/cancel, and fails closed on non-TTY", async () => {
      // 1. Interactive TTY: zero secret echo, handles backspace (\x08 and \x7f), arrow keys, and Windows \r\n
      const input = new PassThrough() as PassThrough & SecretInputStream;
      input.isTTY = true;
      input.isRaw = false;
      const rawModes: boolean[] = [];
      input.setRawMode = (mode: boolean) => {
        rawModes.push(mode);
        input.isRaw = mode;
        return input;
      };
      const echoed: string[] = [];
      const output = { write: (chunk: string) => echoed.push(chunk) };

      const promise = readSecretFromStream("OAuth Client secret: ", input, output);
      input.write("GOCSPX-abX");
      input.write("\x08"); // Windows backspace removes 'X'
      input.write("\u001b[A"); // Arrow key ignored
      input.write("cdY\x7f"); // DEL removes 'Y'
      input.write("1234\r\n");
      const secret = await promise;

      expect(secret).toBe("GOCSPX-abcd1234");
      expect(echoed.join("")).toBe("OAuth Client secret: \n");
      expect(echoed.join("")).not.toContain("GOCSPX");
      expect(rawModes).toEqual([true, false]);

      // 2. Ctrl+C cancels cleanly, restores terminal mode, and never leaks partial secret in error
      const inputCancel = new PassThrough() as PassThrough & SecretInputStream;
      inputCancel.isTTY = true;
      inputCancel.isRaw = false;
      const cancelModes: boolean[] = [];
      inputCancel.setRawMode = (mode: boolean) => {
        cancelModes.push(mode);
        inputCancel.isRaw = mode;
        return inputCancel;
      };
      const cancelPromise = readSecretFromStream("Secret: ", inputCancel, { write: () => {} });
      inputCancel.write(`${FAKE_CLIENT_SECRET.slice(0, 12)}\u0003`);
      await expect(cancelPromise).rejects.toThrow(/cancelled/i);
      try {
        await cancelPromise;
      } catch (err) {
        expect(String(err)).not.toContain(FAKE_CLIENT_SECRET.slice(0, 12));
      }
      expect(cancelModes).toEqual([true, false]);

      // 3. Stream error restores raw mode cleanly and rejects without leaking partial secret
      const inputErr = new PassThrough() as PassThrough & SecretInputStream;
      inputErr.isTTY = true;
      inputErr.isRaw = false;
      const errModes: boolean[] = [];
      inputErr.setRawMode = (mode: boolean) => {
        errModes.push(mode);
        inputErr.isRaw = mode;
        return inputErr;
      };
      const errPromise = readSecretFromStream("Secret: ", inputErr, { write: () => {} });
      inputErr.write(FAKE_CLIENT_SECRET.slice(0, 8));
      inputErr.emit("error", new Error("TTY read error"));
      await expect(errPromise).rejects.toThrow(/Failed to read OAuth Client secret/i);
      expect(errModes).toEqual([true, false]);

      // 4. Non-TTY fails closed (never silently falls back to visible echo)
      const nonTty = new PassThrough() as PassThrough & SecretInputStream;
      nonTty.isTTY = false;
      await expect(readSecretFromStream("Secret: ", nonTty, { write: () => {} })).rejects.toThrow(/refusing plaintext fallback/i);

      // 4. TTY without setRawMode fails closed
      const noRaw = new PassThrough() as PassThrough & SecretInputStream;
      noRaw.isTTY = true;
      await expect(readSecretFromStream("Secret: ", noRaw, { write: () => {} })).rejects.toThrow(/refusing plaintext fallback/i);

      // 5. initCommand uses askSecret when provided without touching saveCredentials structure
      withTempConfigDir();
      const askCalls: string[] = [];
      const secretCalls: string[] = [];
      const mockDeps: InitDeps = {
        ask: async (q) => {
          askCalls.push(q);
          if (q.includes("Client ID")) return "cid-123";
          return "";
        },
        askSecret: async (q) => {
          secretCalls.push(q);
          return FAKE_CLIENT_SECRET;
        },
        signIn: async (_cid, sec) => {
          expect(sec).toBe(FAKE_CLIENT_SECRET);
          return FAKE_REFRESH;
        },
        discover: async () => [],
        log: () => {},
        close: () => {},
      };
      await initCommand({}, () => mockDeps);
      expect(secretCalls).toEqual(["OAuth Client secret: "]);
      expect(askCalls.some((q) => q.includes("Client secret"))).toBe(false);
    });

    it("AUDIT-01: restores TTY raw mode exactly once and consumes zero secret input if output.write(prompt) throws synchronously", async () => {
      for (const initialRaw of [false, true]) {
        const input = new PassThrough() as PassThrough & SecretInputStream;
        input.isTTY = true;
        input.isRaw = initialRaw;
        const rawModes: boolean[] = [];
        input.setRawMode = (mode: boolean) => {
          rawModes.push(mode);
          input.isRaw = mode;
          return input;
        };
        // Pre-buffer secret bytes; readSecretFromStream must NOT consume them if prompt write fails.
        input.write(`${FAKE_CLIENT_SECRET}\r\n`);
        const epipe = Object.assign(new Error("write EPIPE"), { code: "EPIPE" });

        await expect(
          readSecretFromStream("OAuth Client secret: ", input, {
            write() {
              throw epipe;
            },
          }),
        ).rejects.toThrow("write EPIPE");

        expect(rawModes).toEqual([true, initialRaw]);
        expect(input.isRaw).toBe(initialRaw);
        expect(input.listenerCount("data")).toBe(0);
        // Secret bytes remain unconsumed in the stream buffer
        const unread = input.read();
        expect(unread?.toString("utf8")).toBe(`${FAKE_CLIENT_SECRET}\r\n`);
      }
    });

    it("R2: Ctrl+C rejects with cancellation, restores raw mode, removes listeners, and discards partial secret even if output.write throws EPIPE", async () => {
      for (const initialRaw of [false, true]) {
        const input = new PassThrough() as PassThrough & SecretInputStream;
        input.isTTY = true;
        input.isRaw = initialRaw;
        const rawModes: boolean[] = [];
        input.setRawMode = (mode: boolean) => {
          rawModes.push(mode);
          input.isRaw = mode;
          return input;
        };

        const writtenChunks: string[] = [];
        const epipe = Object.assign(new Error("write EPIPE"), { code: "EPIPE" });
        const output = {
          write(chunk: string) {
            writtenChunks.push(chunk);
            if (chunk === "\n") {
              throw epipe;
            }
          },
        };

        const partialSecret = FAKE_CLIENT_SECRET.slice(0, 12);
        const secretPromise = readSecretFromStream("OAuth Client secret: ", input, output);
        expect(input.isRaw).toBe(true);
        expect(input.listenerCount("data")).toBe(1);
        expect(input.listenerCount("error")).toBe(1);
        expect(input.listenerCount("end")).toBe(1);

        input.write(`${partialSecret}\u0003`);

        let caught: unknown;
        let resolved: string | undefined;
        try {
          resolved = await secretPromise;
        } catch (err) {
          caught = err;
        }

        expect(resolved).toBeUndefined();
        expect(caught).toBeInstanceOf(Error);
        expect((caught as Error).message).toMatch(/OAuth Client secret entry cancelled/i);
        expect(String(caught)).not.toContain(partialSecret);
        expect(rawModes).toEqual([true, initialRaw]);
        expect(input.isRaw).toBe(initialRaw);
        expect(input.listenerCount("data")).toBe(0);
        expect(input.listenerCount("error")).toBe(0);
        expect(input.listenerCount("end")).toBe(0);
        expect(writtenChunks).toEqual(["OAuth Client secret: ", "\n"]);
        expect(writtenChunks.join("")).not.toContain(partialSecret);
      }
    });
  });

  describe("AUD-03 — Direct Report Helper Redaction (renderMarkdownReport & findingsToCsv)", () => {
    it("redacts secrets for direct programmatic callers, preserves clean output & digests, preserves CSV formula neutralization, and avoids double-redaction via defineTool", async () => {
      const cleanFinding: EvidenceFinding = {
        id: "f-clean-1",
        category: "landing_page",
        scope: "competitor",
        sourcePlane: "PUBLIC_WEB",
        evidenceClass: "PUBLIC_OBSERVATION",
        claim: "Hero CTA says Start Free Trial",
        sourceName: "Public HTML",
        sourceUrl: "https://rival.example/pricing?utm_source=ads",
        observedAt: "2026-12-20T10:00:00Z",
        confidence: "high",
        limitations: ["Static HTML only"],
      };
      const cleanRun: ResearchRun = {
        id: "run-clean",
        createdAt: "2026-12-20T10:05:00Z",
        competitors: [{ domain: "rival.example" }],
        findings: [cleanFinding],
        warnings: ["Public signals only"],
        unavailableSources: [{ source: "Ads API", reason: "Not accessible" }],
      };

      const cleanMd = renderMarkdownReport(cleanRun);
      const cleanCsv = findingsToCsv([cleanFinding]);
      expect(cleanMd).toContain("Hero CTA says Start Free Trial");
      expect(cleanMd).toContain("Evidence set SHA-256: " + computeEvidenceSetSha256([cleanFinding]));
      expect(cleanMd).toContain(computeEvidenceRecordSha256(cleanFinding));
      expect(cleanCsv).toContain("Hero CTA says Start Free Trial");
      expect(cleanCsv).toContain(computeEvidenceRecordSha256(cleanFinding));
      expect(cleanMd).not.toContain("[REDACTED:");
      expect(cleanCsv).not.toContain("[REDACTED:");

      // Exact AUD-03 leakage reproduction (direct programmatic callers bypassing defineTool)
      const dirtyFinding: EvidenceFinding = {
        ...cleanFinding,
        id: "f-dirty-1",
        claim: `=CMD|Observed token ${FAKE_ACCESS} and Bearer ${FAKE_BEARER}`,
        sourceUrl: `https://rival.example/cb?api_key=${FAKE_API_KEY}&next=https://auth.example/?code=nestedCode99#access_token=${FAKE_ACCESS}`,
        limitations: [`Warning client_secret=${FAKE_CLIENT_SECRET}`],
      };
      const dirtyRun: ResearchRun = {
        ...cleanRun,
        id: "run-dirty",
        findings: [dirtyFinding],
        warnings: [`Leak in warning: ${FAKE_REFRESH}`],
      };

      const dirtyMd = renderMarkdownReport(dirtyRun);
      const dirtyCsv = findingsToCsv([dirtyFinding]);
      assertNoSecrets(dirtyMd);
      assertNoSecrets(dirtyCsv);
      expect(dirtyMd).not.toContain("nestedCode99");
      expect(dirtyCsv).not.toContain("nestedCode99");
      // Provenance digests still present and valid hex
      expect(dirtyMd).toContain(computeEvidenceRecordSha256(dirtyFinding));
      expect(dirtyCsv).toContain(computeEvidenceRecordSha256(dirtyFinding));
      // CSV formula neutralization preserved after redaction
      expect(dirtyCsv).toContain("'=CMD|Observed token [REDACTED:GOOGLE_ACCESS_TOKEN]");

      // No double-redaction when wrapped in MCP defineTool()
      const { server, tools } = fakeMcpServer();
      const store = new AccountStore({ config: { accounts: {} }, credentials: undefined });
      const tool = defineTool(server, store);
      tool("md_direct", "md", {}, async () => text(dirtyMd), { noAccount: true });
      tool("csv_direct", "csv", {}, async () => text(dirtyCsv), { noAccount: true });

      const wrappedMd = (await tools.md_direct.handler({})).content[0].text;
      const wrappedCsv = (await tools.csv_direct.handler({})).content[0].text;
      expect(wrappedMd).toBe(dirtyMd);
      expect(wrappedCsv).toBe(dirtyCsv);
      expect(wrappedMd).not.toContain("[REDACTED:URL_PARAM][REDACTED:URL_PARAM]");
      expect(wrappedCsv).not.toContain("[REDACTED:URL_PARAM][REDACTED:URL_PARAM]");
    });
  });

  describe("AUD-04 — Cross-Boundary Idempotency (appendChange → changes_list → defineTool & renderDoctor → setup_doctor → defineTool)", () => {
    it("never double-redacts URL parameters across changelog/changes_list and doctor/setup_doctor boundaries", async () => {
      withTempConfigDir();
      appendChange("acme", {
        product: "gtm",
        tool: "gtm_upsert",
        summary: `Tag webhook https://x.example/?key=${FAKE_API_KEY}&token=${FAKE_ACCESS}`,
      });

      const { server, tools } = fakeMcpServer();
      const store = new AccountStore({
        config: { default: "acme", accounts: { acme: { customerId: "1234567890", currency: "USD", timezone: "UTC" } } },
        credentials: undefined,
      });
      const tool = defineTool(server, store);
      registerChangesList(tool);

      const listOut = (await tools.changes_list.handler({ limit: 5 })).content[0].text;
      assertNoSecrets(listOut);
      expect(listOut).toContain("https://x.example/?key=[REDACTED:URL_PARAM]&token=[REDACTED:URL_PARAM]");
      expect(listOut).not.toContain("[REDACTED:URL_PARAM][REDACTED:URL_PARAM]");

      // renderDoctor -> setup_doctor -> defineTool
      const doctorLines = await runDoctor({
        credentials: () => ({ clientId: "cid", clientSecret: FAKE_CLIENT_SECRET, refreshToken: FAKE_REFRESH }),
        config: () => ({ default: "acme", accounts: { acme: { customerId: "1234567890", currency: "USD", timezone: "UTC" } } }),
        listAccessible: async () => {
          throw new Error(`Endpoint failed: https://x.example/?key=${FAKE_API_KEY}`);
        },
        adsRead: async () => {},
        keywordPlanner: async () => {},
        ga4: async () => {},
        ga4Admin: async () => {},
        gsc: async () => {},
        gtm: async () => {},
      });
      const doctorOut = renderDoctor(doctorLines);
      expect(doctorOut).toContain("https://x.example/?key=[REDACTED:URL_PARAM]");
      expect(doctorOut).not.toContain("[REDACTED:URL_PARAM][REDACTED:URL_PARAM]");

      // Pass renderDoctor output through defineTool() just as setup_doctor does
      tool("setup_doctor_probe", "doctor probe", {}, async () => text(doctorOut), { noAccount: true });
      const setupDoctorRes = (await tools.setup_doctor_probe.handler({})).content[0].text;
      assertNoSecrets(setupDoctorRes);
      expect(setupDoctorRes).toBe(doctorOut);
      expect(setupDoctorRes).toContain("https://x.example/?key=[REDACTED:URL_PARAM]");
      expect(setupDoctorRes).not.toContain("[REDACTED:URL_PARAM][REDACTED:URL_PARAM]");

      // Also verify real registerAccountTools setup_doctor tool wiring executes cleanly through defineTool
      registerAccountTools(tool, store);
      const realDoctorRes = (await tools.setup_doctor.handler({})).content[0].text;
      assertNoSecrets(realDoctorRes);
      expect(realDoctorRes).not.toContain("[REDACTED:URL_PARAM][REDACTED:URL_PARAM]");
    });
  });
});
