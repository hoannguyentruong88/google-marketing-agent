import { describe, it, expect, vi } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import vm from "node:vm";
import {
  MIN_SERIALIZED_BYTES,
  REDACTION_MARKER_PREFIX,
  ROOT_OUTPUT_LIMIT_MARKER,
  classifyKey,
  containsRedactionMarker,
  isSecretRefEnvelope,
  normalizeKeyName,
  redactError,
  redactString,
  redactUrl,
  redactValue,
} from "../src/core/redaction.js";

// Synthetic test secrets (never real credentials).
const FAKE_ACCESS_TOKEN = "ya29.a0AfB_byTestToken0123456789abcdefghij";
const FAKE_REFRESH_TOKEN = "1//0e9TestRefreshToken0123456789abcdefghij";
const FAKE_API_KEY = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe";
const FAKE_CLIENT_SECRET = "GOCSPX-TestClientSecret0123456789";
const FAKE_JWT =
  "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
const FAKE_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const { publicKey: ED25519_PUBLIC_PEM, privateKey: ED25519_PRIVATE_PEM } = generateKeyPairSync("ed25519", {
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

describe("P3.1.1 standalone secret redaction engine", () => {
  describe("1. Controlled key classification & false-positive regressions", () => {
    it("normalizes key names deterministically", () => {
      expect(normalizeKeyName("client_secret")).toBe("clientsecret");
      expect(normalizeKeyName("Client-Secret")).toBe("clientsecret");
      expect(normalizeKeyName("CLIENT_SECRET")).toBe("clientsecret");
      expect(normalizeKeyName("x-goog-api-key")).toBe("xgoogapikey");
    });

    it("preserves all allowlisted marketing, telemetry, crypto-public, and digest fields", () => {
      const benign = {
        tokenCount: 1500,
        maxTokens: 4096,
        totalTokens: 5596,
        promptTokens: 800,
        completionTokens: 700,
        keyword: "running shoes",
        keywords: ["trail shoes", "marathon gear"],
        keywordText: "best running shoes",
        keywordId: "123456789",
        primaryKey: "campaign_id",
        foreignKey: "ad_group_id",
        keyEvent: "purchase",
        keyEvents: ["purchase", "generate_lead"],
        customKey: "region_us",
        comparisonKey: "ads:brand:q1",
        dedupKey: "sha256:abcdef0123456789",
        keyId: "ci-prod-2026-01",
        signerKeyId: "ci-prod-2026-01",
        expectedKeyId: "ci-prod-2026-01",
        replacementKeyId: "ci-prod-2026-02",
        activeKeyIds: ["ci-prod-2026-01"],
        revokedKeyIds: ["ci-prod-2025-01"],
        publicKeyPem: ED25519_PUBLIC_PEM,
        trustedPublicKeyPem: ED25519_PUBLIC_PEM,
        reportSha256: FAKE_SHA256,
        evidenceSetSha256: FAKE_SHA256,
        graphSha256: FAKE_SHA256,
        rawSha256: FAKE_SHA256,
        filteredSha256: FAKE_SHA256,
        previousHash: FAKE_SHA256,
        entryHash: FAKE_SHA256,
        tokenType: "Bearer",
        authType: "oauth2",
        tokenUri: "https://oauth2.googleapis.com/token",
        secretName: "projects/demo/secrets/ads-dev-token",
        secretRef: "sm://projects/demo/secrets/ads-dev-token/versions/1",
        kmsKeyName: "projects/demo/locations/global/keyRings/ci/cryptoKeys/sign",
        parameterName: "transaction_id",
        displayName: "API Docs Click",
        eventName: "click_api_key_guide",
        countingMethod: "ONCE_PER_EVENT",
        ga4Id: "G-ABCD1234EF",
        gtmId: "GTM-WXYZ123",
        resourceName: "customers/1234567890/campaigns/987654321",
      };

      const res = redactValue(benign, { boundary: "mcp_response" });
      expect(res.redacted).toBe(false);
      expect(res.findings).toEqual([]);
      expect(res.truncatedOrFailedClosed).toBe(false);
      expect(res.value).toEqual(benign);
      // Non-mutating clone check
      expect(res.value).not.toBe(benign);
    });

    it("redacts exact sensitive keys across casing and separators", () => {
      const input = {
        password: "p1",
        passwd: "p2",
        passphrase: "p3",
        client_secret: "s1",
        clientSecret: "s2",
        "client-secret": "s3",
        CLIENT_SECRET: "s4",
        access_token: "t1",
        refresh_token: "t2",
        developer_token: "t3",
        id_token: "t4",
        api_key: "k1",
        "x-api-key": "k2",
        "x-goog-api-key": "k3",
        privateKeyPem: "pk1",
        Authorization: "Bearer something",
        "Proxy-Authorization": "Basic dXNlcjpwYXNz",
        Cookie: "sid=abc123",
        "Set-Cookie": "sid=abc123; HttpOnly",
        code_verifier: "v1",
        code_challenge: "c1",
        auth_code: "ac1",
      };

      const res = redactValue(input, { boundary: "audit_log" });
      expect(res.redacted).toBe(true);
      const out = res.value as Record<string, string>;
      for (const [k, v] of Object.entries(out)) {
        expect(v.startsWith(REDACTION_MARKER_PREFIX), `expected ${k} to be redacted`).toBe(true);
      }
      // Original object must not be mutated
      expect(input.client_secret).toBe("s1");
      expect(input.password).toBe("p1");
    });

    it("redacts bounded suffix-matched compound sensitive keys without false positives", () => {
      expect(classifyKey("gtmApiSecret").sensitive).toBe(true);
      expect(classifyKey("stripeWebhookSecret").sensitive).toBe(true);
      expect(classifyKey("ed25519PrivateKeyPem").sensitive).toBe(true);
      expect(classifyKey("customSigningKey").sensitive).toBe(true);
      expect(classifyKey("googleDeveloperToken").sensitive).toBe(true);
      expect(classifyKey("serviceAuthToken").sensitive).toBe(true);

      // Must NOT match benign keys
      expect(classifyKey("tokenCount").sensitive).toBe(false);
      expect(classifyKey("maxTokens").sensitive).toBe(false);
      expect(classifyKey("keyword").sensitive).toBe(false);
      expect(classifyKey("primaryKey").sensitive).toBe(false);
      expect(classifyKey("publicKeyPem").sensitive).toBe(false);
      expect(classifyKey("keyId").sensitive).toBe(false);
      expect(classifyKey("reportSha256").sensitive).toBe(false);
    });

    it("still applies value-based secret detection inside allowlisted keys", () => {
      const input = {
        keyword: `promo ${FAKE_ACCESS_TOKEN}`,
        displayName: `Key ${FAKE_API_KEY}`,
        publicKeyPem: ED25519_PRIVATE_PEM.trim(), // Someone accidentally put a PRIVATE key in publicKeyPem!
      };
      const res = redactValue(input, { boundary: "mcp_response" });
      expect(res.redacted).toBe(true);
      const out = res.value as Record<string, string>;
      expect(out.keyword).toBe("promo [REDACTED:GOOGLE_ACCESS_TOKEN]");
      expect(out.displayName).toBe("Key [REDACTED:GOOGLE_API_KEY]");
      expect(out.publicKeyPem).toBe("[REDACTED:PEM_PRIVATE_KEY]");
      expect(JSON.stringify(out)).not.toContain(FAKE_ACCESS_TOKEN);
      expect(JSON.stringify(out)).not.toContain(FAKE_API_KEY);
      expect(JSON.stringify(out)).not.toContain("PRIVATE KEY-----");
    });

    it("redacts GTM { key, value } parameter pairs when key is sensitive while preserving benign pairs", () => {
      const gtmTag = {
        name: "Server Webhook Tag",
        parameter: [
          { type: "template", key: "measurementId", value: "G-12345678" },
          { type: "template", key: "api_secret", value: "gtm_super_secret_value_123" },
          { type: "template", key: "webhookSecret", value: "whsec_abcdef123456" },
          { type: "template", key: "customBannerSecret", value: "cbsec_999888777" },
        ],
      };
      const res = redactValue(gtmTag, { boundary: "changelog" });
      expect(res.redacted).toBe(true);
      const params = (res.value as typeof gtmTag).parameter;
      expect(params[0]).toEqual({ type: "template", key: "measurementId", value: "G-12345678" });
      expect(params[1]).toEqual({ type: "template", key: "api_secret", value: "[REDACTED:KEY:apisecret]" });
      expect(params[2]).toEqual({ type: "template", key: "webhookSecret", value: "[REDACTED:KEY:webhooksecret]" });
      expect(params[3]).toEqual({ type: "template", key: "customBannerSecret", value: "[REDACTED:KEY:secret]" });
      expect(res.findings.some((f) => f.source === "key_value_pair")).toBe(true);
    });

    it("preserves valid opaque SecretRefEnvelope and rejects smuggled or invalid envelopes", () => {
      const validRef = {
        __secretRef: true as const,
        ref: "sm://projects/my-proj/secrets/gtm-api-secret/versions/1",
        kind: "gtm_api_secret",
      };
      const smuggledRef = {
        __secretRef: true as const,
        ref: `sm://projects/p/secrets/${FAKE_API_KEY}`,
        kind: "gtm_api_secret",
      };
      const extraFieldRef = {
        __secretRef: true as const,
        ref: "sm://projects/p/secrets/s/versions/1",
        kind: "gtm_api_secret",
        rawSecret: "leaked",
      };

      expect(isSecretRefEnvelope(validRef)).toBe(true);
      expect(isSecretRefEnvelope(smuggledRef)).toBe(false);
      expect(isSecretRefEnvelope(extraFieldRef)).toBe(false);

      const res = redactValue({ api_secret: validRef, other_secret: extraFieldRef }, { boundary: "changelog" });
      const out = res.value as Record<string, unknown>;
      expect(out.api_secret).toEqual(validRef);
      expect(out.other_secret).toBe("[REDACTED:KEY:secret]");
    });
  });

  describe("2. Secret pattern detection (direct values, PEMs, inline KV, GTM HTML)", () => {
    it("redacts every supported direct secret token class with zero raw leakage", () => {
      const text = [
        `access=${FAKE_ACCESS_TOKEN}.`,
        `refresh=${FAKE_REFRESH_TOKEN}`,
        `api=${FAKE_API_KEY}`,
        `secret=${FAKE_CLIENT_SECRET}`,
        `jwt=${FAKE_JWT}`,
        "Authorization: Bearer abcdef1234567890XYZ",
        "Proxy-Authorization: Basic dXNlcjpwYXNzMTIzNA==",
        "Standalone Bearer tok_0123456789abcdefghijklmnop",
        "client_secret=my_plain_client_secret_value",
        "developer-token: devTok_9876543210abcdef",
      ].join("\n");

      const res = redactString(text, { boundary: "mcp_response" });
      expect(res.redacted).toBe(true);
      expect(res.value).toContain("[REDACTED:GOOGLE_ACCESS_TOKEN].");
      expect(res.value).toContain("[REDACTED:GOOGLE_REFRESH_TOKEN]");
      expect(res.value).toContain("[REDACTED:GOOGLE_API_KEY]");
      expect(res.value).toContain("[REDACTED:GOOGLE_CLIENT_SECRET]");
      expect(res.value).toContain("[REDACTED:JWT]");
      expect(res.value).toContain("[REDACTED:AUTH_HEADER]");
      expect(res.value).toContain("[REDACTED:INLINE_SECRET]");

      for (const secret of [
        FAKE_ACCESS_TOKEN,
        FAKE_REFRESH_TOKEN,
        FAKE_API_KEY,
        FAKE_CLIENT_SECRET,
        FAKE_JWT,
        "abcdef1234567890XYZ",
        "dXNlcjpwYXNzMTIzNA==",
        "tok_0123456789abcdefghijklmnop",
        "my_plain_client_secret_value",
        "devTok_9876543210abcdef",
      ]) {
        expect(res.value).not.toContain(secret);
      }
    });

    it("distinguishes Ed25519 public key PEM from private key PEM (full and truncated)", () => {
      const pubRes = redactString(ED25519_PUBLIC_PEM, { boundary: "report_export" });
      expect(pubRes.redacted).toBe(false);
      expect(pubRes.value).toBe(ED25519_PUBLIC_PEM);

      const privRes = redactString(`Key:\n${ED25519_PRIVATE_PEM.trim()}\nDone`, { boundary: "report_export" });
      expect(privRes.redacted).toBe(true);
      expect(privRes.value).toBe("Key:\n[REDACTED:PEM_PRIVATE_KEY]\nDone");
      expect(privRes.value).not.toContain("PRIVATE KEY-----");

      const truncatedPriv = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB";
      const truncRes = redactString(truncatedPriv, { boundary: "error" });
      expect(truncRes.redacted).toBe(true);
      expect(truncRes.value).toBe("[REDACTED:PEM_PRIVATE_KEY]");
      expect(truncRes.value).not.toContain("b3BlbnNzaC");
    });

    it("preserves benign inline prose, SHA-256 digests, marketing URLs, and GTM markup", () => {
      const benign = [
        "tokenCount=1500 maxTokens=4096 keyword=running_shoes primaryKey=campaign_id",
        "Use Bearer token authentication for OAuth2 requests.",
        `Report SHA-256: ${FAKE_SHA256}`,
        `<script>window.dataLayer.push({ event: "purchase", send_to: "G-ABCD1234EF", container: "GTM-WXYZ123" });</script>`,
        `https://example.com/shoes?utm_source=google&utm_medium=cpc&gclid=EAIaIQobChMI1234567890&page=2#pricing`,
      ].join("\n");

      const res = redactString(benign, { boundary: "mcp_response" });
      expect(res.redacted).toBe(false);
      expect(res.value).toBe(benign);
    });

    it("redacts secrets inside GTM Custom HTML while preserving benign script tags", () => {
      const gtmHtml = `<script>window.dataLayer.push({ event: "lead", gtm: "GTM-WXYZ123" }); fetch("https://hook.example.com/ingest?api_key=${FAKE_API_KEY}", { headers: { Authorization: "Bearer ${FAKE_ACCESS_TOKEN}" } });</script>`;
      const res = redactString(gtmHtml, { boundary: "mcp_response" });
      expect(res.redacted).toBe(true);
      expect(res.value).toContain('gtm: "GTM-WXYZ123"');
      expect(res.value).toContain("https://hook.example.com/ingest?api_key=[REDACTED:URL_PARAM]");
      expect(res.value).not.toContain(FAKE_API_KEY);
      expect(res.value).not.toContain(FAKE_ACCESS_TOKEN);
    });
  });

  describe("3. URL handling (query, fragments, SPA hash routes, relative, embedded, nested, malformed)", () => {
    it("redacts userinfo, sensitive query params, and sensitive fragments independently while preserving benign params", () => {
      const raw = `https://admin:hunter2@api.example.com/v1/items?utm_source=google&gclid=abc123&key=${FAKE_API_KEY}&state=st_98765&code=4/0Axyz123#access_token=${FAKE_ACCESS_TOKEN}&refresh_token=${FAKE_REFRESH_TOKEN}&client_secret=${FAKE_CLIENT_SECRET}&tab=overview`;
      const res = redactUrl(raw);
      expect(res.mode).toBe("absolute");
      expect(res.redacted).toBe(true);
      expect(res.value).toBe(
        "https://[REDACTED:URL_CREDENTIALS]@api.example.com/v1/items?utm_source=google&gclid=abc123&key=[REDACTED:URL_PARAM]&state=[REDACTED:URL_PARAM]&code=[REDACTED:URL_PARAM]#access_token=[REDACTED:URL_FRAGMENT_PARAM]&refresh_token=[REDACTED:URL_FRAGMENT_PARAM]&client_secret=[REDACTED:URL_FRAGMENT_PARAM]&tab=overview",
      );
      for (const secret of ["hunter2", FAKE_API_KEY, "st_98765", "4/0Axyz123", FAKE_ACCESS_TOKEN, FAKE_REFRESH_TOKEN, FAKE_CLIENT_SECRET]) {
        expect(res.value).not.toContain(secret);
      }
    });

    it("handles SPA hash routes and raw token fragments independently", () => {
      const spa = "https://app.example.com/#/auth/callback?code=4/0AsecretCode&state=csrfState123&view=dashboard";
      const spaRes = redactUrl(spa);
      expect(spaRes.redacted).toBe(true);
      expect(spaRes.value).toBe(
        "https://app.example.com/#/auth/callback?code=[REDACTED:URL_FRAGMENT_PARAM]&state=[REDACTED:URL_FRAGMENT_PARAM]&view=dashboard",
      );

      const rawTokFrag = `https://app.example.com/landing#${FAKE_ACCESS_TOKEN}`;
      const fragRes = redactUrl(rawTokFrag);
      expect(fragRes.redacted).toBe(true);
      expect(fragRes.value).toBe("https://app.example.com/landing#[REDACTED:GOOGLE_ACCESS_TOKEN]");

      const benignAnchor = "https://app.example.com/landing?utm_campaign=spring#pricing-table";
      const benignRes = redactUrl(benignAnchor);
      expect(benignRes.redacted).toBe(false);
      expect(benignRes.value).toBe(benignAnchor);
    });

    it("handles relative URLs without leaking any synthetic sentinel origin", () => {
      const rel = `/oauth/callback?code=4/0ArelSecret&state=relState99&lang=en#access_token=${FAKE_ACCESS_TOKEN}`;
      const res = redactUrl(rel);
      expect(res.mode).toBe("relative");
      expect(res.redacted).toBe(true);
      expect(res.value).toBe(
        "/oauth/callback?code=[REDACTED:URL_PARAM]&state=[REDACTED:URL_PARAM]&lang=en#access_token=[REDACTED:URL_FRAGMENT_PARAM]",
      );
      expect(res.value).not.toContain("relative.invalid");
      expect(res.value).not.toContain("4/0ArelSecret");
      expect(res.value).not.toContain("relState99");
      expect(res.value).not.toContain(FAKE_ACCESS_TOKEN);

      const parentRel = "../login?client_secret=secretValue999";
      const parentRes = redactUrl(parentRel);
      expect(parentRes.mode).toBe("relative");
      expect(parentRes.value).toBe("../login?client_secret=[REDACTED:URL_PARAM]");
    });

    it("handles nested percent-encoded URLs (depth 1 and depth 2) without mutating benign nested URLs", () => {
      // Depth 1: secret inside nested redirect_uri
      const innerSecret = `https://app.example.com/cb?code=nestedCode123&utm_source=ads#access_token=${FAKE_ACCESS_TOKEN}`;
      const depth1 = `https://accounts.example.com/auth?next=${encodeURIComponent(innerSecret)}`;
      const d1Res = redactUrl(depth1);
      expect(d1Res.redacted).toBe(true);
      expect(d1Res.value).not.toContain("nestedCode123");
      expect(d1Res.value).not.toContain(FAKE_ACCESS_TOKEN);
      expect(decodeURIComponent(d1Res.value)).toContain("code=[REDACTED:URL_PARAM]");
      expect(decodeURIComponent(d1Res.value)).toContain("access_token=[REDACTED:URL_FRAGMENT_PARAM]");

      // Depth 2: double-encoded nested secret -> fail closed on param value
      const depth2 = `https://accounts.example.com/auth?next=${encodeURIComponent(encodeURIComponent(innerSecret))}`;
      const d2Res = redactUrl(depth2);
      expect(d2Res.redacted).toBe(true);
      expect(d2Res.value).toBe("https://accounts.example.com/auth?next=[REDACTED:URL_NESTED_SECRET]");
      expect(d2Res.value).not.toContain("nestedCode123");
      expect(d2Res.value).not.toContain(FAKE_ACCESS_TOKEN);

      // Benign nested URL: MUST remain byte-for-byte identical (no re-encoding mutation!)
      const benignInner = "https://example.com/shoes?utm_source=google&q=hello%20world#reviews";
      const benignOuter = `https://tracker.example.com/click?next=${encodeURIComponent(benignInner)}&gclid=g123`;
      const benignRes = redactUrl(benignOuter);
      expect(benignRes.redacted).toBe(false);
      expect(benignRes.value).toBe(benignOuter);
    });

    it("handles embedded absolute and relative URLs inside prose and Markdown links", () => {
      const prose = `Visit [login](https://auth.example.com/?state=st123&utm_medium=email) or callback /oauth/cb?code=cb999&state=st456#access_token=${FAKE_ACCESS_TOKEN}.`;
      const res = redactString(prose, { boundary: "cli_output" });
      expect(res.redacted).toBe(true);
      expect(res.value).toContain("[login](https://auth.example.com/?state=[REDACTED:URL_PARAM]&utm_medium=email)");
      expect(res.value).toContain("/oauth/cb?code=[REDACTED:URL_PARAM]&state=[REDACTED:URL_PARAM]#access_token=[REDACTED:URL_FRAGMENT_PARAM].");
      expect(res.value).not.toContain("st123");
      expect(res.value).not.toContain("cb999");
      expect(res.value).not.toContain(FAKE_ACCESS_TOKEN);
    });

    it("fails closed / scrubs malformed URLs safely without throwing or returning raw secrets", () => {
      const malformed1 = `http://user:passSecret@[invalid-host/?code=malCode123&bad=%E0%A4%A#access_token=${FAKE_ACCESS_TOKEN}`;
      const m1 = redactUrl(malformed1);
      expect(m1.mode).toBe("failed_closed");
      expect(m1.redacted).toBe(true);
      expect(m1.value).toBe("[REDACTED:MALFORMED_URL]");
      expect(m1.value).not.toContain("passSecret");
      expect(m1.value).not.toContain("malCode123");
      expect(m1.value).not.toContain(FAKE_ACCESS_TOKEN);

      const nonStr = redactUrl(12345 as unknown as string);
      expect(nonStr.mode).toBe("failed_closed");
      expect(nonStr.value).toBe("[REDACTED:MALFORMED_URL]");
    });
  });

  describe("4. Detection-only encoded shadow views (percent, JSON-escape, zero-width, layered)", () => {
    it("detects percent-encoded, JSON-escaped, zero-width split, and layered obfuscated secrets", () => {
      // Percent-encoded refresh token (single & double)
      const pct1 = `payload=1%2F%2F0e9TestRefreshToken0123456789abcdefghij`;
      const r1 = redactString(pct1, { boundary: "audit_log" });
      expect(r1.redacted).toBe(true);
      expect(r1.value).not.toContain("TestRefreshToken");

      const pct2 = `payload=1%252F%252F0e9TestRefreshToken0123456789abcdefghij`;
      const r2 = redactString(pct2, { boundary: "audit_log" });
      expect(r2.redacted).toBe(true);
      expect(r2.value).not.toContain("TestRefreshToken");

      // JSON-escaped dot in ya29 token
      const jsonEsc = `prefix ya29\\u002ea0AfB_byTestToken0123456789abcdefghij suffix`;
      const r3 = redactString(jsonEsc, { boundary: "audit_log" });
      expect(r3.redacted).toBe(true);
      expect(r3.value).toBe("prefix [REDACTED:GOOGLE_ACCESS_TOKEN:ENCODED] suffix");
      expect(r3.value).not.toContain("TestToken0123456789");

      // Zero-width split access token
      const zw = `token ya29.\u200Ba0AfB_\uFEFFbyTestToken0123456789abcdefghij end`;
      const r4 = redactString(zw, { boundary: "audit_log" });
      expect(r4.redacted).toBe(true);
      expect(r4.value).toBe("token [REDACTED:GOOGLE_ACCESS_TOKEN:ENCODED] end");
      expect(r4.value).not.toContain("TestToken0123456789");

      // Layered obfuscation: JSON \u002f + %2F + zero-width
      const layered = `1\\u002f%2F\u200B0e9TestRefreshToken0123456789abcdefghij`;
      const r5 = redactString(layered, { boundary: "audit_log" });
      expect(r5.redacted).toBe(true);
      expect(r5.value).not.toContain("TestRefreshToken");
    });

    it("never mutates or normalizes benign text containing Unicode, ZWJ emoji, percent-encoding, or JSON escapes", () => {
      const benign = 'Giảm giá 50%25 — chạy bộ\u200d🏃‍♂️ "Line1\\nLine2" %ZZ literal';
      const res = redactString(benign, { boundary: "mcp_response" });
      expect(res.redacted).toBe(false);
      expect(res.value).toBe(benign);
    });
  });

  describe("5. Safe traversal, cycles, depth/node/size bounds, binary, and hostile objects", () => {
    it("handles circular references while preserving shared non-cyclic references", () => {
      const shared = { keyword: "shoes", secret: "shh" };
      const cyclic: Record<string, unknown> = { a: shared, b: shared };
      cyclic.self = cyclic;

      const res = redactValue(cyclic, { boundary: "mcp_response" });
      expect(res.redacted).toBe(true);
      const out = res.value as Record<string, unknown>;
      expect(out.a).toEqual({ keyword: "shoes", secret: "[REDACTED:KEY:secret]" });
      expect(out.b).toEqual({ keyword: "shoes", secret: "[REDACTED:KEY:secret]" });
      expect(out.self).toBe("[REDACTED:CIRCULAR]");
    });

    it("enforces maxDepth, maxNodes, maxStringBytes, and maxOutputBytes", () => {
      // Depth limit
      let deep: Record<string, unknown> = { leaf: "ok" };
      for (let i = 0; i < 25; i++) deep = { child: deep };
      const depthRes = redactValue(deep, { boundary: "mcp_response", limits: { maxDepth: 5 } });
      expect(depthRes.truncatedOrFailedClosed).toBe(true);
      expect(JSON.stringify(depthRes.value)).toContain("[REDACTED:DEPTH_LIMIT]");

      // Node limit
      const wide = Array.from({ length: 50 }, (_, i) => ({ id: i }));
      const nodeRes = redactValue(wide, { boundary: "mcp_response", limits: { maxNodes: 10 } });
      expect(nodeRes.truncatedOrFailedClosed).toBe(true);
      expect(JSON.stringify(nodeRes.value)).toContain("[REDACTED:NODE_LIMIT]");

      // String byte limit (multi-byte UTF-8 safe)
      const longStr = "á".repeat(500); // 1000 UTF-8 bytes
      const strRes = redactString(longStr, { boundary: "mcp_response", limits: { maxStringBytes: 100 } });
      expect(strRes.truncatedOrFailedClosed).toBe(true);
      expect(strRes.value).toContain("[REDACTED:STRING_TRUNCATED:1000B]");

      // Cumulative output byte limit
      const manyStrings = Array.from({ length: 20 }, () => "x".repeat(50));
      const outRes = redactValue(manyStrings, { boundary: "mcp_response", limits: { maxOutputBytes: 256 } });
      expect(outRes.truncatedOrFailedClosed).toBe(true);
      expect(JSON.stringify(outRes.value)).toContain("[REDACTED:OUTPUT_LIMIT]");
    });

    it("handles Buffer, Uint8Array, ArrayBuffer, and serialized Buffer JSON according to boundary", () => {
      const buf = Buffer.from(FAKE_ACCESS_TOKEN, "utf8");
      const u8 = new Uint8Array([1, 2, 3, 4]);
      const serializedBuf = { type: "Buffer", data: [10, 20, 30] };

      const mcpRes = redactValue({ buf, u8, serializedBuf }, { boundary: "mcp_response" });
      expect(mcpRes.value).toEqual({
        buf: `[REDACTED:BINARY:${buf.byteLength}B]`,
        u8: "[REDACTED:BINARY:4B]",
        serializedBuf: "[REDACTED:BINARY:3B]",
      });
      expect(JSON.stringify(mcpRes.value)).not.toContain(FAKE_ACCESS_TOKEN);

      const changelogRes = redactValue({ buf, u8, serializedBuf }, { boundary: "changelog" });
      expect(changelogRes.value).toEqual({
        buf: `<${buf.byteLength} bytes>`,
        u8: "<4 bytes>",
        serializedBuf: "<3 bytes>",
      });
    });

    it("handles throwing getters, hostile Proxies, and prototype-pollution keys fail-closed", () => {
      const withThrowingGetter = {
        safe: "visible",
        get explode() {
          throw new Error(`Boom ${FAKE_CLIENT_SECRET}`);
        },
      };
      const gRes = redactValue(withThrowingGetter, { boundary: "mcp_response" });
      expect(gRes.redacted).toBe(true);
      expect(gRes.truncatedOrFailedClosed).toBe(true);
      expect(gRes.value).toEqual({ safe: "visible", explode: "[REDACTED:PROPERTY_ACCESS_ERROR]" });
      expect(JSON.stringify(gRes.value)).not.toContain(FAKE_CLIENT_SECRET);

      const hostileProxy = new Proxy(
        {},
        {
          ownKeys() {
            throw new Error(`Proxy leak ${FAKE_ACCESS_TOKEN}`);
          },
        },
      );
      const pRes = redactValue(hostileProxy, { boundary: "mcp_response" });
      expect(pRes.redacted).toBe(true);
      expect(pRes.truncatedOrFailedClosed).toBe(true);
      expect(pRes.value).toBe("[REDACTED:SANITIZATION_ERROR]");
      expect(JSON.stringify(pRes)).not.toContain(FAKE_ACCESS_TOKEN);

      const protoPayload = JSON.parse('{"__proto__":{"polluted":true},"safe":"ok"}');
      const protoRes = redactValue(protoPayload, { boundary: "mcp_response" });
      expect(Object.prototype.hasOwnProperty.call(protoRes.value, "__proto__")).toBe(false);
      expect(({} as Record<string, unknown>).polluted).toBeUndefined();
      expect((protoRes.value as Record<string, unknown>).safe).toBe("ok");
    });

    it("containsRedactionMarker detects nested markers and fails closed on hostile objects or excessive depth", () => {
      expect(containsRedactionMarker({ ok: "value", n: 42 })).toBe(false);
      expect(containsRedactionMarker({ nested: [{ a: "x [REDACTED:URL_PARAM] y" }] })).toBe(true);

      const cyclic: Record<string, unknown> = { ok: "clean" };
      cyclic.self = cyclic;
      expect(containsRedactionMarker(cyclic)).toBe(false);

      const hostile = {
        get bad() {
          throw new Error("boom");
        },
      };
      expect(containsRedactionMarker(hostile)).toBe(true);

      let deep: Record<string, unknown> = { leaf: "clean" };
      for (let i = 0; i < 20; i++) deep = { next: deep };
      expect(containsRedactionMarker(deep, 5)).toBe(true);
    });
  });

  describe("6. Standalone redactError() (allowlisted extraction & fail-closed)", () => {
    it("sanitizes Error.message, multi-level Error.cause chains, and circular cause references", () => {
      const root = new Error(`Token refresh failed for ${FAKE_REFRESH_TOKEN}`);
      const mid = new Error(`Upstream https://oauth2.googleapis.com/token?client_secret=${FAKE_CLIENT_SECRET}`, {
        cause: root,
      });
      const top = new Error("Google Ads query failed", { cause: mid });

      const res = redactError(top);
      expect(res.redacted).toBe(true);
      expect(res.failedClosed).toBe(false);
      expect(res.message).toContain("Google Ads query failed");
      expect(res.message).toContain("client_secret=[REDACTED:URL_PARAM]");
      expect(res.message).toContain("[REDACTED:GOOGLE_REFRESH_TOKEN]");
      expect(res.message).not.toContain(FAKE_REFRESH_TOKEN);
      expect(res.message).not.toContain(FAKE_CLIENT_SECRET);

      // Circular cause
      const circ: Error & { cause?: unknown } = new Error("Loop error");
      circ.cause = circ;
      const circRes = redactError(circ);
      expect(circRes.message).toContain("[REDACTED:CIRCULAR_CAUSE]");
    });

    it("never reads or serializes SDK config, headers, request, or raw response bodies", () => {
      let configAccessed = false;
      let headersAccessed = false;
      let requestAccessed = false;

      const sdkErr = {
        message: `Request failed with status 401`,
        get config() {
          configAccessed = true;
          return {
            headers: { Authorization: `Bearer ${FAKE_ACCESS_TOKEN}`, "developer-token": "secretDevTok123" },
            data: { client_secret: FAKE_CLIENT_SECRET, refresh_token: FAKE_REFRESH_TOKEN },
          };
        },
        get headers() {
          headersAccessed = true;
          return { Cookie: "session=secretCookie" };
        },
        get request() {
          requestAccessed = true;
          return { rawBody: FAKE_JWT };
        },
        response: {
          status: 401,
          headers: { "set-cookie": "sid=leaked" },
          data: {
            error: "invalid_grant",
            error_description: `Bad grant for code=secretCode123 and ${FAKE_ACCESS_TOKEN}`,
          },
        },
      };

      const res = redactError(sdkErr);
      expect(configAccessed).toBe(false);
      expect(headersAccessed).toBe(false);
      expect(requestAccessed).toBe(false);
      expect(res.redacted).toBe(true);
      expect(res.message).toContain("invalid_grant:");
      expect(res.message).toContain("[REDACTED:GOOGLE_ACCESS_TOKEN]");
      for (const secret of [FAKE_ACCESS_TOKEN, FAKE_CLIENT_SECRET, FAKE_REFRESH_TOKEN, FAKE_JWT, "secretDevTok123", "leaked"]) {
        expect(res.message).not.toContain(secret);
      }

      // Raw string response.data must NEVER be serialized
      const rawHtmlBodyErr = {
        response: {
          status: 502,
          data: `<html><body>Upstream dump ${FAKE_CLIENT_SECRET}</body></html>`,
        },
      };
      const rawRes = redactError(rawHtmlBodyErr);
      expect(rawRes.message).toBe("HTTP 502 (response body omitted)");
      expect(rawRes.message).not.toContain(FAKE_CLIENT_SECRET);
      expect(rawRes.message).not.toContain("<html>");
    });

    it("sanitizes Google Ads errors[] entries including violating_text and never dumps unknown objects via JSON.stringify", () => {
      const adsErr = {
        errors: [
          {
            message: `Policy violation in URL https://example.com/?api_key=${FAKE_API_KEY}`,
            error_code: { policy_finding_error: "POLICY_FINDING" },
            location: { field_path_elements: [{ field_name: "operations", index: 0 }, { field_name: "final_urls" }] },
            details: {
              policy_violation_details: {
                key: { policy_name: "TRADEMARK", violating_text: `Promo ${FAKE_ACCESS_TOKEN}` },
                is_exemptible: true,
              },
            },
          },
        ],
      };

      const adsRes = redactError(adsErr);
      expect(adsRes.redacted).toBe(true);
      expect(adsRes.message).toContain("api_key=[REDACTED:URL_PARAM]");
      expect(adsRes.message).toContain('[TRADEMARK: "Promo [REDACTED:GOOGLE_ACCESS_TOKEN]", exemptible=true]');
      expect(adsRes.message).toContain("at operations[0].final_urls");
      expect(adsRes.message).not.toContain(FAKE_API_KEY);
      expect(adsRes.message).not.toContain(FAKE_ACCESS_TOKEN);

      // Unknown plain object with NO message -> must NOT JSON.stringify!
      const unknownObj = { secretBlob: FAKE_CLIENT_SECRET, headers: { Authorization: `Bearer ${FAKE_ACCESS_TOKEN}` } };
      const uRes = redactError(unknownObj);
      expect(uRes.message).toBe("Unexpected error object (details omitted)");
      expect(uRes.message).not.toContain(FAKE_CLIENT_SECRET);
      expect(uRes.message).not.toContain(FAKE_ACCESS_TOKEN);
    });

    it("fails closed on throwing error getters and never falls back to raw unsanitized error", () => {
      const hostileErr = {
        get message() {
          throw new Error(`Raw secret in getter ${FAKE_CLIENT_SECRET}`);
        },
      };
      const res = redactError(hostileErr);
      expect(res.redacted).toBe(true);
      expect(res.failedClosed).toBe(true);
      expect(res.message).toBe("[REDACTED:ERROR_SANITIZATION_FAILED]");
      expect(res.message).not.toContain(FAKE_CLIENT_SECRET);
    });
  });

  describe("7. Determinism & linear behavior on adversarial near-miss inputs", () => {
    it("produces bit-for-bit identical output across repeated invocations", () => {
      const payload = {
        keyword: "running shoes",
        client_secret: FAKE_CLIENT_SECRET,
        url: `https://example.com/?utm_source=ads&code=abc#access_token=${FAKE_ACCESS_TOKEN}`,
        nested: { key: "api_secret", value: "s3cr3t" },
        digest: FAKE_SHA256,
        publicKeyPem: ED25519_PUBLIC_PEM,
      };
      const r1 = redactValue(payload, { boundary: "report_export" });
      const r2 = redactValue(payload, { boundary: "report_export" });
      expect(JSON.stringify(r1)).toBe(JSON.stringify(r2));
    });

    it("handles large adversarial near-miss strings cleanly without backtracking hangs", () => {
      const adversarial = [
        "ya29." + "a".repeat(20_000),
        "Bearer" + " ".repeat(20_000) + "not_a_token",
        "-----BEGIN PRIVATE KEY-----\n" + "A".repeat(20_000),
        "%25".repeat(5_000),
        "eyJ" + ".".repeat(20_000),
      ].join("\n");

      const res = redactString(adversarial, { boundary: "mcp_response" });
      expect(res.redacted).toBe(true);
      expect(res.value).toContain("[REDACTED:PEM_PRIVATE_KEY]");
      expect(res.value).toContain("[REDACTED:GOOGLE_ACCESS_TOKEN]");
    });
  });

  describe("8. P3.1.1.2 security remediation regressions (SR-01 through SR-09)", () => {
    it("SR-01: rejects accessor-based SecretRefEnvelope (top-level & nested) and prevents TOCTOU secret leaks", () => {
      let topReads = 0;
      const toctouTop = {
        __secretRef: true,
        kind: "gtm_api_secret",
        get ref() {
          return ++topReads <= 3 ? "sm://projects/p/secrets/s/versions/1" : FAKE_ACCESS_TOKEN;
        },
      };
      expect(isSecretRefEnvelope(toctouTop)).toBe(false);
      expect(topReads).toBe(0); // Descriptor inspection must NOT even invoke the getter!

      const topRes = redactValue(toctouTop, { boundary: "changelog" });
      expect(topReads).toBe(1); // Single-read snapshot: getter invoked at most once, never reaches read 4
      expect(JSON.stringify(topRes)).not.toContain(FAKE_ACCESS_TOKEN);

      // Accessor returning a secret on read 1 is rejected as SecretRef and redacted by value scanner
      const getterSecretTop = {
        __secretRef: true,
        kind: "gtm_api_secret",
        get ref() {
          return FAKE_ACCESS_TOKEN;
        },
      };
      const topSecretRes = redactValue(getterSecretTop, { boundary: "changelog" });
      expect(topSecretRes.redacted).toBe(true);
      expect((topSecretRes.value as Record<string, unknown>).ref).toBe("[REDACTED:GOOGLE_ACCESS_TOKEN]");
      expect(JSON.stringify(topSecretRes)).not.toContain(FAKE_ACCESS_TOKEN);

      let nestedReads = 0;
      const toctouNested = {
        api_secret: {
          __secretRef: true,
          kind: "gtm_api_secret",
          get ref() {
            return ++nestedReads <= 6 ? "sm://projects/p/secrets/s/versions/1" : FAKE_ACCESS_TOKEN;
          },
        },
      };
      const nestedRes = redactValue(toctouNested, { boundary: "changelog" });
      expect(nestedRes.redacted).toBe(true);
      expect((nestedRes.value as Record<string, unknown>).api_secret).toBe("[REDACTED:KEY:apisecret]");
      expect(nestedReads).toBe(0);
      expect(JSON.stringify(nestedRes)).not.toContain(FAKE_ACCESS_TOKEN);

      // Reject forged envelopes with non-enumerable props, symbol keys, or non-plain prototypes
      const nonEnum: Record<string, unknown> = {
        __secretRef: true,
        ref: "sm://projects/p/secrets/s/versions/1",
        kind: "gtm_api_secret",
      };
      Object.defineProperty(nonEnum, "hidden", { value: FAKE_CLIENT_SECRET, enumerable: false });
      expect(isSecretRefEnvelope(nonEnum)).toBe(false);

      const withSym: Record<PropertyKey, unknown> = {
        __secretRef: true,
        ref: "sm://projects/p/secrets/s/versions/1",
        kind: "gtm_api_secret",
        [Symbol("extra")]: FAKE_CLIENT_SECRET,
      };
      expect(isSecretRefEnvelope(withSym)).toBe(false);

      class CustomRef {
        __secretRef = true as const;
        ref = "sm://projects/p/secrets/s/versions/1";
        kind = "gtm_api_secret";
      }
      expect(isSecretRefEnvelope(new CustomRef())).toBe(false);

      // preserveSecretRefs: false redacts valid SecretRef under sensitive key
      const validRef = { __secretRef: true as const, ref: "sm://projects/p/secrets/s/versions/1", kind: "gtm_api_secret" };
      const disabledRes = redactValue({ api_secret: validRef }, { boundary: "changelog", preserveSecretRefs: false });
      expect((disabledRes.value as Record<string, unknown>).api_secret).toBe("[REDACTED:KEY:apisecret]");
    });

    it("SR-02: prevents TOCTOU getter bypass on GTM { key, value } pairs via single-read snapshot", () => {
      let keyReads = 0;
      const toctouPair = {
        get key() {
          return ++keyReads === 1 ? "api_secret" : "measurementId";
        },
        value: "raw_gtm_secret_999",
      };
      const r1 = redactValue(toctouPair, { boundary: "changelog" });
      expect(keyReads).toBe(1);
      expect(r1.redacted).toBe(true);
      expect(r1.value).toEqual({ key: "api_secret", value: "[REDACTED:KEY:apisecret]" });
      expect(JSON.stringify(r1)).not.toContain("raw_gtm_secret_999");

      // Reverse flip: returns benign on read 1, sensitive on read 2 -> output STILL reflects read 1 consistently
      let keyReads2 = 0;
      const toctouPair2 = {
        get key() {
          return ++keyReads2 === 1 ? "measurementId" : "api_secret";
        },
        value: "G-12345678",
      };
      const r2 = redactValue(toctouPair2, { boundary: "changelog" });
      expect(keyReads2).toBe(1);
      expect(r2.value).toEqual({ key: "measurementId", value: "G-12345678" });
    });

    it("SR-03: redacts unencoded nested absolute & relative URLs in next=, redirect_uri=, return_url= and URL-in-URL fragments", () => {
      const cases = [
        `https://tracker.example.com/go?next=https://app.example.com/cb?code=secretCode999&state=st888`,
        `https://accounts.example.com/login?redirect_uri=https://app.example.com/cb?access_token=${FAKE_ACCESS_TOKEN}`,
        `https://accounts.example.com/login?return_url=/oauth/cb?code=relCode777#refresh_token=${FAKE_REFRESH_TOKEN}`,
        `https://app.example.com/#next=${encodeURIComponent(`https://inner.example.com/cb?code=fragNested555#access_token=${FAKE_ACCESS_TOKEN}`)}`,
      ];

      for (const c of cases) {
        const res = redactUrl(c);
        expect(res.redacted).toBe(true);
        for (const secret of ["secretCode999", "st888", "relCode777", "fragNested555", FAKE_ACCESS_TOKEN, FAKE_REFRESH_TOKEN]) {
          expect(res.value).not.toContain(secret);
        }
      }

      // Benign unencoded nested URL must remain untouched
      const benign = "https://tracker.example.com/go?next=https://app.example.com/home?utm_source=ads";
      const benignRes = redactUrl(benign);
      expect(benignRes.redacted).toBe(false);
      expect(benignRes.value).toBe(benign);
    });

    it("SR-04: strictly enforces maxSerializedBytes (UTF-8 JSON bytes), single sentinel, single limit finding, root fallback, and maxTraversalBytes separation", () => {
      const utf8JsonBytes = (v: unknown) => Buffer.byteLength(JSON.stringify(v), "utf8");

      // 1. 5,000-element array with 128-byte strict serialized budget
      const bigArr = Array.from({ length: 5000 }, (_, i) => (i === 0 ? `ok ${FAKE_ACCESS_TOKEN}` : "a".repeat(50)));
      const arrRes = redactValue(bigArr, { boundary: "mcp_response", limits: { maxSerializedBytes: 128 } });
      const arrJson = JSON.stringify(arrRes.value);
      expect(arrRes.truncatedOrFailedClosed).toBe(true);
      expect(utf8JsonBytes(arrRes.value)).toBeLessThanOrEqual(128);
      expect(arrJson).not.toContain(FAKE_ACCESS_TOKEN);
      expect((arrRes.value as unknown[]).filter((x) => x === ROOT_OUTPUT_LIMIT_MARKER).length).toBe(1);
      expect(arrRes.findings.filter((f) => f.source === "limit").length).toBe(1);

      // 2. 5,000-key object with 128-byte budget (object double-sentinel reproduction!)
      const wideObj: Record<string, string> = {};
      for (let i = 0; i < 5000; i++) wideObj[`k_${i}`] = i === 0 ? FAKE_CLIENT_SECRET : "v".repeat(30);
      const wideRes = redactValue(wideObj, { boundary: "mcp_response", limits: { maxSerializedBytes: 128 } });
      const wideJson = JSON.stringify(wideRes.value);
      expect(wideRes.truncatedOrFailedClosed).toBe(true);
      expect(utf8JsonBytes(wideRes.value)).toBeLessThanOrEqual(128);
      expect(wideJson).not.toContain(FAKE_CLIENT_SECRET);
      const outWide = wideRes.value as Record<string, unknown>;
      expect(outWide.__truncated).toBe(ROOT_OUTPUT_LIMIT_MARKER);
      // Strictly ONE limit sentinel in the object (no `k_3: "[REDACTED:OUTPUT_LIMIT]"` alongside `__truncated`!)
      expect(Object.values(outWide).filter((v) => v === ROOT_OUTPUT_LIMIT_MARKER).length).toBe(1);
      expect(wideRes.findings.filter((f) => f.source === "limit").length).toBe(1);

      // 3. Multiple long redaction markers with 128-byte budget
      const manyMarkers = {
        client_secret: FAKE_CLIENT_SECRET,
        access_token: FAKE_ACCESS_TOKEN,
        refresh_token: FAKE_REFRESH_TOKEN,
        developer_token: "dev_secret_123456",
        private_key_pem: ED25519_PRIVATE_PEM,
        webhook_secret: "whsec_secret_123456",
        api_secret: "apisec_123456",
      };
      const markerRes = redactValue(manyMarkers, { boundary: "mcp_response", limits: { maxSerializedBytes: 128 } });
      const markerJson = JSON.stringify(markerRes.value);
      expect(markerRes.truncatedOrFailedClosed).toBe(true);
      expect(utf8JsonBytes(markerRes.value)).toBeLessThanOrEqual(128);
      expect(Object.values(markerRes.value as Record<string, unknown>).filter((v) => v === ROOT_OUTPUT_LIMIT_MARKER).length).toBe(1);
      expect(markerRes.findings.filter((f) => f.source === "limit").length).toBe(1);
      for (const secret of [FAKE_CLIENT_SECRET, FAKE_ACCESS_TOKEN, FAKE_REFRESH_TOKEN, "dev_secret_123456", "whsec_secret_123456"]) {
        expect(markerJson).not.toContain(secret);
      }

      // 4. Unicode & JSON-escaped strings (quotes, backslashes, newlines, control chars) with 128-byte budget
      const escapedPayload = {
        quotes: '"'.repeat(40),
        backslashes: "\\".repeat(40),
        newlines: "\n".repeat(40),
        unicode: "🔥".repeat(15) + FAKE_ACCESS_TOKEN,
        ctrl: "\u0001\u0002\u001f".repeat(15),
      };
      const escRes = redactValue(escapedPayload, { boundary: "mcp_response", limits: { maxSerializedBytes: 128 } });
      expect(escRes.truncatedOrFailedClosed).toBe(true);
      expect(utf8JsonBytes(escRes.value)).toBeLessThanOrEqual(128);
      expect(JSON.stringify(escRes.value)).not.toContain(FAKE_ACCESS_TOKEN);
      expect(escRes.findings.filter((f) => f.source === "limit").length).toBe(1);

      // 5. Long property names with 128-byte budget
      const longKeys: Record<string, string> = {};
      longKeys["k".repeat(200)] = FAKE_API_KEY;
      longKeys["m".repeat(200)] = "other";
      const longKeyRes = redactValue(longKeys, { boundary: "mcp_response", limits: { maxSerializedBytes: 128 } });
      expect(longKeyRes.truncatedOrFailedClosed).toBe(true);
      expect(utf8JsonBytes(longKeyRes.value)).toBeLessThanOrEqual(128);
      expect(JSON.stringify(longKeyRes.value)).not.toContain(FAKE_API_KEY);
      expect(longKeyRes.findings.filter((f) => f.source === "limit").length).toBe(1);

      // 6. Nested arrays and objects cannot independently exceed global serialized budget
      const nested = {
        level1: [
          { a: "hello".repeat(10), secret: FAKE_ACCESS_TOKEN, b: [1, 2, 3, { c: "world".repeat(10) }] },
          { d: "more".repeat(20), e: [FAKE_REFRESH_TOKEN, "tail".repeat(10)] },
        ],
      };
      const nestedRes = redactValue(nested, { boundary: "mcp_response", limits: { maxSerializedBytes: 128 } });
      expect(nestedRes.truncatedOrFailedClosed).toBe(true);
      expect(utf8JsonBytes(nestedRes.value)).toBeLessThanOrEqual(128);
      expect(JSON.stringify(nestedRes.value)).not.toContain(FAKE_ACCESS_TOKEN);
      expect(JSON.stringify(nestedRes.value)).not.toContain(FAKE_REFRESH_TOKEN);

      // 7. Sparse array of length 10,000,000 (strictly bounded iteration & serialized bytes)
      const sparse: unknown[] = [];
      sparse[10_000_000] = `leaked ${FAKE_ACCESS_TOKEN}`;
      const sparseRes = redactValue(sparse, { boundary: "mcp_response", limits: { maxSerializedBytes: 128 } });
      expect(sparseRes.redacted).toBe(true);
      expect(sparseRes.truncatedOrFailedClosed).toBe(true);
      expect(utf8JsonBytes(sparseRes.value)).toBeLessThanOrEqual(128);
      expect(JSON.stringify(sparseRes.value)).toContain("[REDACTED:GOOGLE_ACCESS_TOKEN]");
      expect(JSON.stringify(sparseRes.value)).not.toContain(FAKE_ACCESS_TOKEN);
      expect((sparseRes.value as unknown[]).length).toBeLessThanOrEqual(2);

      // 8. Root fallback behavior & minimum supported serialized budget (MIN_SERIALIZED_BYTES = 25)
      expect(MIN_SERIALIZED_BYTES).toBe(25);
      const minFitRes = redactValue({ a: "ok" }, { boundary: "mcp_response", limits: { maxSerializedBytes: MIN_SERIALIZED_BYTES } });
      expect(minFitRes.truncatedOrFailedClosed).toBe(false);
      expect(utf8JsonBytes(minFitRes.value)).toBeLessThanOrEqual(MIN_SERIALIZED_BYTES);

      const minFallbackRes = redactValue(
        { a: "too long for 25 bytes", secret: FAKE_ACCESS_TOKEN },
        { boundary: "mcp_response", limits: { maxSerializedBytes: MIN_SERIALIZED_BYTES } },
      );
      expect(minFallbackRes.value).toBe(ROOT_OUTPUT_LIMIT_MARKER);
      expect(minFallbackRes.truncatedOrFailedClosed).toBe(true);
      expect(utf8JsonBytes(minFallbackRes.value)).toBe(MIN_SERIALIZED_BYTES);
      expect(utf8JsonBytes(minFallbackRes.value)).toBeLessThanOrEqual(MIN_SERIALIZED_BYTES);
      expect(JSON.stringify(minFallbackRes)).not.toContain(FAKE_ACCESS_TOKEN);
      expect(minFallbackRes.findings.filter((f) => f.source === "limit").length).toBe(1);

      // 9. Sub-minimum budget (< MIN_SERIALIZED_BYTES = 25) fails closed immediately without traversal
      let subMinReads = 0;
      const subMinInput = {
        get secret() {
          subMinReads++;
          return FAKE_CLIENT_SECRET;
        },
      };
      const subMinRes = redactValue(subMinInput, { boundary: "mcp_response", limits: { maxSerializedBytes: 10 } });
      expect(subMinReads).toBe(0);
      expect(subMinRes.value).toBe(ROOT_OUTPUT_LIMIT_MARKER);
      expect(subMinRes.truncatedOrFailedClosed).toBe(true);
      expect(subMinRes.findings).toEqual([
        { boundary: "mcp_response", path: "$", rule: "LIMIT:INVALID_SERIALIZED_BUDGET", source: "limit" },
      ]);
      expect(JSON.stringify(subMinRes)).not.toContain(FAKE_CLIENT_SECRET);

      // 10. Separate maxTraversalBytes stops traversal early independently of maxSerializedBytes;
      // deprecated maxOutputBytes alias enforces strict maxSerializedBytes for backward compatibility
      const travRes = redactValue(
        { a: "x".repeat(200), b: "y".repeat(200), secret: FAKE_ACCESS_TOKEN },
        { boundary: "mcp_response", limits: { maxTraversalBytes: 128, maxSerializedBytes: 1024 } },
      );
      expect(travRes.truncatedOrFailedClosed).toBe(true);
      expect(travRes.findings.some((f) => f.rule === "LIMIT:MAX_TRAVERSAL_BYTES")).toBe(true);
      expect(JSON.stringify(travRes)).not.toContain(FAKE_ACCESS_TOKEN);

      const compatRes = redactValue(wideObj, { boundary: "mcp_response", limits: { maxOutputBytes: 128 } });
      expect(utf8JsonBytes(compatRes.value)).toBeLessThanOrEqual(128);
      expect(JSON.stringify(compatRes.value)).not.toContain(FAKE_CLIENT_SECRET);
    });

    it("SR-05: detects percent-encoded queries/fragments and zero-width tokens in URL paths via redactUrl() while keeping benign paths untouched", () => {
      const encPath = "https://example.com/cb%3Fcode%3DsecretCode999%26state%3Dst888";
      const res = redactUrl(encPath);
      expect(res.redacted).toBe(true);
      expect(res.value).toBe("https://example.com/[REDACTED:URL_SECRET:ENCODED]");
      expect(res.value).not.toContain("secretCode999");
      expect(res.value).not.toContain("st888");

      const zwPath = `https://example.com/tokens/ya29.\u200Ba0AfB_byTestToken0123456789abcdefghij`;
      const zwRes = redactUrl(zwPath);
      expect(zwRes.redacted).toBe(true);
      expect(zwRes.value).not.toContain("TestToken0123456789");

      const benignPath = "https://example.com/search/running%20shoes%252026?utm_source=google";
      const benignRes = redactUrl(benignPath);
      expect(benignRes.redacted).toBe(false);
      expect(benignRes.value).toBe(benignPath);
    });

    it("SR-06: preserves balanced parentheses in embedded URLs while trimming unmatched Markdown/prose parentheses", () => {
      const prose = "See https://en.wikipedia.org/wiki/Foo_(bar)?code=secretCode999&state=st888 now";
      const r1 = redactString(prose, { boundary: "cli_output" });
      expect(r1.redacted).toBe(true);
      expect(r1.value).toBe(
        "See https://en.wikipedia.org/wiki/Foo_(bar)?code=[REDACTED:URL_PARAM]&state=[REDACTED:URL_PARAM] now",
      );
      expect(r1.value).not.toContain("secretCode999");

      const md = "Check [wiki](https://en.wikipedia.org/wiki/Foo_(bar)?code=mdSecret123) and (https://example.com/?state=parenState).";
      const r2 = redactString(md, { boundary: "cli_output" });
      expect(r2.redacted).toBe(true);
      expect(r2.value).toBe(
        "Check [wiki](https://en.wikipedia.org/wiki/Foo_(bar)?code=[REDACTED:URL_PARAM]) and (https://example.com/?state=[REDACTED:URL_PARAM]).",
      );
      expect(r2.value).not.toContain("mdSecret123");
      expect(r2.value).not.toContain("parenState");
    });

    it("SR-07: prevents partial secret prefix leakage at maxStringBytes truncation boundary for every supported token family", () => {
      const tokenSamples = [
        { name: "google_access", token: FAKE_ACCESS_TOKEN, prefixCheck: "ya29." },
        { name: "google_refresh", token: FAKE_REFRESH_TOKEN, prefixCheck: "1//" },
        { name: "google_api_key", token: FAKE_API_KEY, prefixCheck: "AIza" },
        { name: "google_client_secret", token: FAKE_CLIENT_SECRET, prefixCheck: "GOCSPX-" },
        { name: "jwt", token: FAKE_JWT, prefixCheck: "eyJhbG" },
        { name: "auth_header", token: `Authorization: Bearer ${FAKE_ACCESS_TOKEN}`, prefixCheck: "Bearer ya29" },
        { name: "pem_private", token: ED25519_PRIVATE_PEM.trim(), prefixCheck: "-----BEGIN PRIVATE" },
        { name: "inline_secret", token: "client_secret=superSecretInline987654321", prefixCheck: "superSecret" },
      ];

      for (const sample of tokenSamples) {
        // Position the token so it straddles the exact 70-byte cutoff
        const straddling = "x".repeat(58) + sample.token + "y".repeat(40);
        const res = redactString(straddling, { boundary: "mcp_response", limits: { maxStringBytes: 70 } });
        expect(res.redacted, sample.name).toBe(true);
        expect(res.truncatedOrFailedClosed, sample.name).toBe(true);
        expect(res.value, sample.name).not.toContain(sample.token);
        expect(res.value, sample.name).not.toContain(sample.prefixCheck);
        expect(res.value, sample.name).toContain("[REDACTED:STRING_TRUNCATED:");
      }
    });

    it("SR-08: fails closed on malformed URLs for sensitive boundaries and avoids leaking trailing ! on query secrets", () => {
      // Sensitive boundary (`oauth_diagnostic` default) MUST fail closed on malformed URLs
      const malformedBenignLooking = "http://bad host/path?utm_source=ads#secret_fragment_data";
      const oauthRes = redactUrl(malformedBenignLooking, { boundary: "oauth_diagnostic" });
      expect(oauthRes.mode).toBe("failed_closed");
      expect(oauthRes.value).toBe("[REDACTED:MALFORMED_URL]");
      expect(oauthRes.value).not.toContain("secret_fragment_data");

      // Uninspectable authority (whitespace/control chars) also fails closed even when failClosedOnMalformed is false
      const ctrlRes = redactUrl("https://example.com/\u0000?code=abc", { boundary: "cli_output", failClosedOnMalformed: false });
      expect(ctrlRes.mode).toBe("failed_closed");
      expect(ctrlRes.value).toBe("[REDACTED:MALFORMED_URL]");

      // Trailing `!` in query secret must be consumed inside the redacted value, not leaked outside
      const bangUrl = "Link https://a.example/?code=sec1! done";
      const bangRes = redactString(bangUrl, { boundary: "cli_output" });
      expect(bangRes.value).toBe("Link https://a.example/?code=[REDACTED:URL_PARAM] done");
      expect(bangRes.value).not.toContain("sec1");
      expect(bangRes.value).not.toContain("]!");
    });

    it("SR-09: uses single-read snapshot in redactError(), avoids duplicate Caused by failure, and handles cross-realm Errors", () => {
      let ecReads = 0;
      const singleReadErr = {
        errors: [
          {
            get error_code() {
              ecReads++;
              return { auth_error: "OAUTH_TOKEN_INVALID" };
            },
            message: `Rejected ${FAKE_ACCESS_TOKEN}`,
          },
        ],
      };
      const eRes = redactError(singleReadErr);
      expect(ecReads).toBe(1);
      expect(eRes.message).toContain("[REDACTED:GOOGLE_ACCESS_TOKEN]");
      expect(eRes.message).not.toContain(FAKE_ACCESS_TOKEN);

      // Hostile Proxy on redactError: single fail-closed message, NO duplicate `Caused by:` failure
      const getTrapProxy = new Proxy(
        { message: FAKE_ACCESS_TOKEN },
        {
          get() {
            throw new Error(`TRAP_${FAKE_CLIENT_SECRET}`);
          },
        },
      );
      const pErrRes = redactError(getTrapProxy);
      expect(pErrRes.failedClosed).toBe(true);
      expect(pErrRes.message).toBe("[REDACTED:ERROR_SANITIZATION_FAILED]");
      expect(pErrRes.message).not.toContain("Caused by:");
      expect(pErrRes.message).not.toContain(FAKE_ACCESS_TOKEN);
      expect(pErrRes.message).not.toContain(FAKE_CLIENT_SECRET);

      // Cross-realm Error inside redactValue(): routed through redactError() so raw SDK config/headers/body are omitted
      const crossRealmErr = vm.runInNewContext(
        `(() => { const e = new Error("Cross-realm failure ${FAKE_ACCESS_TOKEN}"); e.config = { headers: { Authorization: "Bearer ${FAKE_CLIENT_SECRET}" } }; e.response = { status: 500, data: "<html>raw ${FAKE_REFRESH_TOKEN}</html>" }; return e; })()`,
      );
      expect(crossRealmErr instanceof Error).toBe(false);
      const crRes = redactValue({ err: crossRealmErr }, { boundary: "mcp_response" });
      const crJson = JSON.stringify(crRes.value);
      expect(crRes.redacted).toBe(true);
      expect(crJson).toContain("[REDACTED:GOOGLE_ACCESS_TOKEN]");
      expect(crJson).not.toContain(FAKE_ACCESS_TOKEN);
      expect(crJson).not.toContain(FAKE_CLIENT_SECRET);
      expect(crJson).not.toContain(FAKE_REFRESH_TOKEN);
      expect(crJson).not.toContain("<html>");
    });

    it("handles all hostile Proxy traps, custom toJSON(), null-prototype objects, Symbol properties, and nested markers safely", () => {
      for (const trap of ["get", "ownKeys", "getOwnPropertyDescriptor", "getPrototypeOf"] as const) {
        const proxy = new Proxy(
          { secret: FAKE_ACCESS_TOKEN, message: FAKE_ACCESS_TOKEN },
          {
            [trap]() {
              throw new Error(`TRAP_LEAK_${FAKE_CLIENT_SECRET}`);
            },
          },
        );
        const rv = redactValue(proxy, { boundary: "mcp_response" });
        const re = redactError(proxy);
        expect(JSON.stringify(rv), `redactValue ${trap}`).not.toContain(FAKE_ACCESS_TOKEN);
        expect(JSON.stringify(rv), `redactValue ${trap}`).not.toContain(FAKE_CLIENT_SECRET);
        expect(re.message, `redactError ${trap}`).not.toContain(FAKE_ACCESS_TOKEN);
        expect(re.message, `redactError ${trap}`).not.toContain(FAKE_CLIENT_SECRET);
        expect(isSecretRefEnvelope(proxy), `isSecretRef ${trap}`).toBe(false);
      }

      // Custom toJSON() must NEVER be invoked
      let toJsonCalled = false;
      const protoToJson = Object.create({
        toJSON() {
          toJsonCalled = true;
          return { leaked: FAKE_ACCESS_TOKEN };
        },
      });
      protoToJson.safe = "ok";
      const rProto = redactValue(protoToJson, { boundary: "mcp_response" });
      expect(toJsonCalled).toBe(false);
      expect(JSON.stringify(rProto.value)).toBe('{"safe":"ok"}');

      // Null-prototype & Symbol properties
      const nullProto = Object.assign(Object.create(null), { client_secret: FAKE_CLIENT_SECRET, keyword: "shoes" });
      const rNull = redactValue(nullProto, { boundary: "mcp_response" });
      expect(rNull.value).toEqual({ client_secret: "[REDACTED:KEY:clientsecret]", keyword: "shoes" });

      const withSym: Record<PropertyKey, unknown> = { keyword: "shoes", [Symbol("s")]: FAKE_ACCESS_TOKEN };
      const rSym = redactValue(withSym, { boundary: "mcp_response" });
      expect(Object.getOwnPropertySymbols(rSym.value as object)).toHaveLength(0);
      expect(JSON.stringify(rSym.value)).not.toContain(FAKE_ACCESS_TOKEN);

      // Deep nested markers in arrays/objects + sparse array markers
      expect(containsRedactionMarker({ a: [{ b: [{ c: "x [REDACTED:URL_PARAM]" }] }] })).toBe(true);
      const sparseMarker: unknown[] = [];
      sparseMarker[1_000_000] = "[REDACTED:KEY:secret]";
      expect(containsRedactionMarker(sparseMarker)).toBe(true);

      // Sanitizer internal exception (non-string input to redactString) fails closed
      const badStr = redactString(null as unknown as string, { boundary: "mcp_response" });
      expect(badStr.redacted).toBe(true);
      expect(badStr.truncatedOrFailedClosed).toBe(true);
      expect(badStr.value).toBe("[REDACTED:SANITIZATION_ERROR]");
    });

    it("BF-01: converts BigInt to JSON-safe decimal strings and fails closed on non-serializable output", () => {
      const utf8JsonBytes = (v: unknown) => Buffer.byteLength(JSON.stringify(v), "utf8");
      const containsRawBigInt = (v: unknown): boolean => {
        if (typeof v === "bigint") return true;
        if (!v || typeof v !== "object") return false;
        if (Array.isArray(v)) return v.some(containsRawBigInt);
        return Object.values(v as Record<string, unknown>).some(containsRawBigInt);
      };

      // 1. Root small BigInt
      const r1 = redactValue(12345678901234567890n, { boundary: "mcp_response", limits: { maxSerializedBytes: 128 } });
      expect(r1.value).toBe("12345678901234567890");
      expect(containsRawBigInt(r1.value)).toBe(false);
      expect(utf8JsonBytes(r1.value)).toBe(22);
      expect(utf8JsonBytes(r1.value)).toBeLessThanOrEqual(128);

      // 2. Nested BigInt in an object
      const r2 = redactValue(
        { account: { customerId: 642263731332n, negativeDelta: -9007199254740993n } },
        { boundary: "mcp_response", limits: { maxSerializedBytes: 128 } },
      );
      expect(r2.value).toEqual({ account: { customerId: "642263731332", negativeDelta: "-9007199254740993" } });
      expect(containsRawBigInt(r2.value)).toBe(false);
      expect(utf8JsonBytes(r2.value)).toBeLessThanOrEqual(128);

      // 3. BigInt inside arrays
      const r3 = redactValue([0n, 42n, [999999999999999999n]], {
        boundary: "mcp_response",
        limits: { maxSerializedBytes: 128 },
      });
      expect(r3.value).toEqual(["0", "42", ["999999999999999999"]]);
      expect(containsRawBigInt(r3.value)).toBe(false);
      expect(utf8JsonBytes(r3.value)).toBeLessThanOrEqual(128);

      // 4. BigInt combined with sensitive fields
      const r4 = redactValue(
        { id: 42n, keyword: "shoes", client_secret: FAKE_CLIENT_SECRET, note: `tok ${FAKE_ACCESS_TOKEN}` },
        { boundary: "mcp_response", limits: { maxSerializedBytes: 256 } },
      );
      const r4Json = JSON.stringify(r4.value);
      expect(r4.redacted).toBe(true);
      expect(containsRawBigInt(r4.value)).toBe(false);
      expect(utf8JsonBytes(r4.value)).toBeLessThanOrEqual(256);
      expect(r4Json).toContain('"id":"42"');
      expect(r4Json).not.toContain(FAKE_CLIENT_SECRET);
      expect(r4Json).not.toContain(FAKE_ACCESS_TOKEN);

      // 5. BigInt exceeding a tight serialized budget
      const hugeBigInt = BigInt("9".repeat(200));
      const r5 = redactValue(hugeBigInt, { boundary: "mcp_response", limits: { maxSerializedBytes: 128 } });
      expect(r5.value).toBe(ROOT_OUTPUT_LIMIT_MARKER);
      expect(r5.truncatedOrFailedClosed).toBe(true);
      expect(containsRawBigInt(r5.value)).toBe(false);
      expect(utf8JsonBytes(r5.value)).toBe(25);
      expect(utf8JsonBytes(r5.value)).toBeLessThanOrEqual(128);

      // 6. BigInt combined with escaped Unicode and long strings under tight budget
      const r6 = redactValue(
        { id: 1n, quotes: '"'.repeat(40), unicode: "🔥".repeat(15), secret: FAKE_ACCESS_TOKEN, tail: "x".repeat(80) },
        { boundary: "mcp_response", limits: { maxSerializedBytes: 128 } },
      );
      const r6Json = JSON.stringify(r6.value);
      expect(r6.truncatedOrFailedClosed).toBe(true);
      expect(containsRawBigInt(r6.value)).toBe(false);
      expect(utf8JsonBytes(r6.value)).toBeLessThanOrEqual(128);
      expect(r6Json).not.toContain(FAKE_ACCESS_TOKEN);

      // 7. Serialization failure causing measureSerializedJsonUtf8Bytes() to return null -> fail closed!
      // Using numeric array `[1, 2, 3]` ensures JSON.stringify is invoked only in the final verification step.
      const spy1 = vi.spyOn(JSON, "stringify").mockImplementationOnce(() => {
        throw new TypeError(`Simulated serialization error ${FAKE_CLIENT_SECRET}`);
      });
      const r7 = redactValue([1, 2, 3], { boundary: "mcp_response", limits: { maxSerializedBytes: 128 } });
      spy1.mockRestore();
      const r7Json = JSON.stringify(r7.value);
      expect(r7.value).toBe("[REDACTED:SANITIZATION_ERROR]");
      expect(r7.redacted).toBe(true);
      expect(r7.truncatedOrFailedClosed).toBe(true);
      expect(r7.findings).toContainEqual({
        boundary: "mcp_response",
        path: "$",
        rule: "ERROR:NON_SERIALIZABLE_OUTPUT",
        source: "error",
      });
      expect(utf8JsonBytes(r7.value)).toBe(31);
      expect(utf8JsonBytes(r7.value)).toBeLessThanOrEqual(128);
      expect(r7Json).not.toContain(FAKE_CLIENT_SECRET);

      // 8. Serialization failure at exact minimum supported budget (MIN_SERIALIZED_BYTES = 25) respects <= 25 bytes!
      // Single-element `[1]` fits within 25 bytes so traversal reaches measureSerializedJsonUtf8Bytes() and exercises BF-01-B.
      const spy2 = vi.spyOn(JSON, "stringify").mockImplementationOnce(() => {
        throw new TypeError(`Simulated min-budget error ${FAKE_ACCESS_TOKEN}`);
      });
      const r8 = redactValue([1], { boundary: "mcp_response", limits: { maxSerializedBytes: MIN_SERIALIZED_BYTES } });
      spy2.mockRestore();
      const r8Json = JSON.stringify(r8.value);
      expect(r8.value).toBe(ROOT_OUTPUT_LIMIT_MARKER);
      expect(r8.redacted).toBe(true);
      expect(r8.truncatedOrFailedClosed).toBe(true);
      expect(r8.findings).toContainEqual({
        boundary: "mcp_response",
        path: "$",
        rule: "ERROR:NON_SERIALIZABLE_OUTPUT",
        source: "error",
      });
      expect(utf8JsonBytes(r8.value)).toBe(MIN_SERIALIZED_BYTES);
      expect(utf8JsonBytes(r8.value)).toBeLessThanOrEqual(MIN_SERIALIZED_BYTES);
      expect(r8Json).not.toContain(FAKE_ACCESS_TOKEN);
    });

    it("AUD-04: repeated redaction (>=3 passes) is strictly idempotent for URLs, nested URLs, multiple params, Markdown links, and blocks marker-prefix spoofing", () => {
      const inputs = [
        `https://x.example/?key=${FAKE_API_KEY}`,
        `https://x.example/?key=[REDACTED:URL_PARAM]`,
        `https://x.example/?key=${FAKE_API_KEY}&token=${FAKE_ACCESS_TOKEN}&state=s123#access_token=${FAKE_ACCESS_TOKEN}`,
        `https://x.example/?next=https://auth.example/cb?code=secretCode99&state=st88`,
        `https://x.example/?next=${encodeURIComponent("https://auth.example/cb?code=encCode77&state=encSt66")}`,
        `/oauth/callback?code=relCode55&state=relSt44#refresh_token=${FAKE_REFRESH_TOKEN}`,
        `See [callback link](https://x.example/?key=${FAKE_API_KEY}&utm_source=ads) and https://user:pass@x.example/path?token=tok123.`,
      ];

      for (const raw of inputs) {
        const pass1 = redactString(raw, { boundary: "mcp_response" });
        const pass2 = redactString(pass1.value, { boundary: "mcp_response" });
        const pass3 = redactString(pass2.value, { boundary: "mcp_response" });
        const pass4 = redactString(pass3.value, { boundary: "changelog" });

        expect(pass2.value).toBe(pass1.value);
        expect(pass2.redacted).toBe(false);
        expect(pass3.value).toBe(pass1.value);
        expect(pass3.redacted).toBe(false);
        expect(pass4.value).toBe(pass1.value);
        expect(pass4.redacted).toBe(false);

        expect(pass1.value).not.toContain("[REDACTED:URL_PARAM][REDACTED:URL_PARAM]");
        expect(pass1.value).not.toContain(FAKE_API_KEY);
        expect(pass1.value).not.toContain(FAKE_ACCESS_TOKEN);
        expect(pass1.value).not.toContain(FAKE_REFRESH_TOKEN);
        expect(pass1.value).not.toContain("secretCode99");
        expect(pass1.value).not.toContain("encCode77");
        expect(pass1.value).not.toContain("relCode55");
      }

      // Exact original AUD-04 repro
      const repro1 = redactString("https://x.example/?key=[REDACTED:URL_PARAM]", { boundary: "mcp_response" });
      expect(repro1.value).toBe("https://x.example/?key=[REDACTED:URL_PARAM]");
      expect(repro1.redacted).toBe(false);

      // Marker-prefix spoofing MUST STILL be redacted (cannot smuggle secret behind [REDACTED:...])
      const spoofed = redactString("https://x.example/?key=[REDACTED:FAKE]realSecretValue999", { boundary: "mcp_response" });
      expect(spoofed.redacted).toBe(true);
      expect(spoofed.value).toBe("https://x.example/?key=[REDACTED:URL_PARAM]");
      expect(spoofed.value).not.toContain("realSecretValue999");

      // Surround Markdown formatting is preserved
      const mdLink = redactString("Visit [docs](https://x.example/?key=secret123&page=2) now.", { boundary: "mcp_response" });
      expect(mdLink.value).toBe("Visit [docs](https://x.example/?key=[REDACTED:URL_PARAM]&page=2) now.");
      expect(redactString(mdLink.value, { boundary: "mcp_response" }).value).toBe(mdLink.value);
    });

    it("AUD-05: ASCII fast path in jsonStringByteLength preserves exact UTF-8 serialized-byte limits across quotes, backslashes, control chars, Unicode, and BigInt", () => {
      const utf8JsonBytes = (v: unknown) => Buffer.byteLength(JSON.stringify(v), "utf8");
      const payloads: unknown[] = [
        { ascii: "plain printable ASCII ~!@#$%^&*()_+-=[]{}|;:',.<>/? 0123456789" },
        { quote: 'a"b"c"d"e"f"g"h"i"j"k"l"m"n"o"p"q"r"s"t"u"v"w"x"y"z"' },
        { slash: "a\\b\\c\\d\\e\\f\\g\\h\\i\\j\\k\\l\\m\\n\\o\\p\\q\\r\\s\\t" },
        { ctrl: "\u0000\u0001\u0008\t\n\f\r\u001f\u007f".repeat(4) },
        { unicode: "Tiếng Việt 🚀 日本語 العربية".repeat(3) },
        { mixed: { id: 12345678901234567890n, secret: FAKE_ACCESS_TOKEN, text: 'hello "world" \\ \n 🔥' } },
      ];

      for (const budget of [25, 48, 64, 96, 128]) {
        for (const payload of payloads) {
          const res = redactValue(payload, { boundary: "mcp_response", limits: { maxSerializedBytes: budget } });
          const actual = utf8JsonBytes(res.value);
          expect(actual).toBeLessThanOrEqual(budget);
          expect(JSON.stringify(res.value)).not.toContain(FAKE_ACCESS_TOKEN);
        }
      }
    });

    it("AUDIT-03: bounded ASCII fast path (>4096 fallback) preserves exact UTF-8 byte accounting across short/long ASCII, late escapes, Unicode, emoji, and lone surrogates", () => {
      const utf8JsonBytes = (v: unknown) => Buffer.byteLength(JSON.stringify(v), "utf8");

      const cases: Array<{ label: string; payload: unknown; budgets: number[] }> = [
        { label: "short printable ASCII", payload: { s: "a".repeat(512) }, budgets: [25, 64, 520, 530] },
        { label: "boundary 4096 ASCII", payload: { s: "a".repeat(4096) }, budgets: [25, 4100, 4110] },
        { label: "long printable ASCII (>4096)", payload: { s: "b".repeat(8192) }, budgets: [25, 128, 8190, 8210] },
        { label: "long string with late quote", payload: { s: "a".repeat(65535) + '"' }, budgets: [25, 128, 65540, 65560] },
        { label: "long string with late backslash", payload: { s: "a".repeat(16383) + "\\" }, budgets: [25, 128, 16390, 16410] },
        { label: "long string with late control char", payload: { s: "a".repeat(16383) + "\u0007" }, budgets: [25, 128, 16390, 16410] },
        { label: "Unicode & emoji (>4096)", payload: { s: "Tiếng Việt 🚀 日本語 ".repeat(300) }, budgets: [25, 128, 4096, 12000] },
        { label: "lone surrogates", payload: { s: "\uD800".repeat(30) + "\uDFFF".repeat(30) }, budgets: [25, 48, 128, 512] },
        { label: "long ASCII + secret + BigInt", payload: { id: 9007199254740993n, pad: "x".repeat(5000), secret: FAKE_ACCESS_TOKEN }, budgets: [25, 64, 5050, 5200] },
      ];

      for (const { payload, budgets } of cases) {
        for (const budget of budgets) {
          const res = redactValue(payload, { boundary: "mcp_response", limits: { maxSerializedBytes: budget } });
          const actual = utf8JsonBytes(res.value);
          expect(actual).toBeLessThanOrEqual(budget);
          expect(JSON.stringify(res.value)).not.toContain(FAKE_ACCESS_TOKEN);
        }
      }
    });
  });
});
