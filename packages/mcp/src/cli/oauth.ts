// Loopback OAuth for a Desktop-app client: opens the browser, catches the code on 127.0.0.1, returns the refresh token.
// Protected by `state` (rejects forged callbacks) and PKCE (a stolen code is useless without the verifier).

import http from "node:http";
import { randomBytes } from "node:crypto";
import { execFile } from "node:child_process";
import { AddressInfo } from "node:net";
import { google } from "googleapis";
import { normalizeKeyName, redactUrl } from "../core/redaction.js";

export const SCOPES = [
  "https://www.googleapis.com/auth/adwords",
  "https://www.googleapis.com/auth/analytics.readonly",
  "https://www.googleapis.com/auth/analytics.edit",
  "https://www.googleapis.com/auth/webmasters.readonly",
  "https://www.googleapis.com/auth/tagmanager.readonly",
  "https://www.googleapis.com/auth/tagmanager.edit.containers",
  "https://www.googleapis.com/auth/tagmanager.edit.containerversions",
  "https://www.googleapis.com/auth/tagmanager.publish",
];

const TIMEOUT_MS = 5 * 60_000;

function openBrowser(url: string) {
  // Windows: rundll32 passes the URL intact (cmd's "start" would cut it at the first "&")
  const cmd = process.platform === "darwin" ? "open" : process.platform === "win32" ? "rundll32" : "xdg-open";
  const args = process.platform === "win32" ? ["url.dll,FileProtocolHandler", url] : [url];
  execFile(cmd, args, () => {});
}

export type CallbackResult = { status: number; body: string; done?: { code: string } | { error: string } };

/** Pure handler for one loopback request. Only a request with the right state can finish the flow. */
export function handleCallback(rawUrl: string | undefined, base: string, state: string): CallbackResult {
  const u = new URL(rawUrl ?? "/", base);
  const code = u.searchParams.get("code");
  const error = u.searchParams.get("error");
  if (!code && !error) return { status: 404, body: "Not found" };
  if (u.searchParams.get("state") !== state) return { status: 400, body: "Invalid state; ignored." };
  if (error) return { status: 400, body: `Sign-in failed: ${error}`, done: { error: `Google sign-in failed: ${error}` } };
  return { status: 200, body: "Signed in. You can close this tab.", done: { code: code! } };
}

const OAUTH_DIAGNOSTIC_EXTRA_SENSITIVE_PARAMS = new Set(["clientid", "loginhint"]);
const EXACT_REDACTION_MARKER = /^\[REDACTED:[A-Z0-9_:]+\]$/;

function redactExtraDiagnosticParams(segment: string): string {
  if (!segment) return segment;
  const parts = segment.split(/([&;])/);
  for (let i = 0; i < parts.length; i += 2) {
    const pair = parts[i];
    const eqIdx = pair.indexOf("=");
    if (eqIdx === -1) continue;
    const rawKey = pair.slice(0, eqIdx);
    const rawVal = pair.slice(eqIdx + 1);
    let decodedKey = rawKey;
    try {
      decodedKey = decodeURIComponent(rawKey);
    } catch {
      // Keep raw key if malformed percent encoding.
    }
    if (OAUTH_DIAGNOSTIC_EXTRA_SENSITIVE_PARAMS.has(normalizeKeyName(decodedKey)) && !EXACT_REDACTION_MARKER.test(rawVal)) {
      parts[i] = `${rawKey}=[REDACTED:URL_PARAM]`;
    }
  }
  return parts.join("");
}

/**
 * Formats an OAuth authorization URL for terminal/log diagnostics.
 * Redacts state, code, code_challenge, client_id, tokens, and fragments without mutating the browser launch URL.
 */
export function formatOAuthDiagnosticUrl(rawUrl: string): string {
  const base = redactUrl(rawUrl, { boundary: "oauth_diagnostic", failClosedOnMalformed: true });
  if (base.mode === "failed_closed") return base.value;

  const hashIdx = base.value.indexOf("#");
  const beforeHash = hashIdx === -1 ? base.value : base.value.slice(0, hashIdx);
  const rawFragment = hashIdx === -1 ? null : base.value.slice(hashIdx + 1);
  const qIdx = beforeHash.indexOf("?");
  const originAndPath = qIdx === -1 ? beforeHash : beforeHash.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? null : beforeHash.slice(qIdx + 1);

  let out = originAndPath;
  if (rawQuery !== null) out += `?${redactExtraDiagnosticParams(rawQuery)}`;
  if (rawFragment !== null) out += `#${redactExtraDiagnosticParams(rawFragment)}`;
  return out;
}

export async function signIn(clientId: string, clientSecret: string, timeoutMs = TIMEOUT_MS, open = openBrowser): Promise<string> {
  const server = http.createServer();
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const redirect = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const oauth = new google.auth.OAuth2(clientId, clientSecret, redirect);
  const state = randomBytes(16).toString("hex");
  const { codeVerifier, codeChallenge } = await oauth.generateCodeVerifierAsync();
  const launchUrl = oauth.generateAuthUrl({
    access_type: "offline",
    prompt: "consent",
    scope: SCOPES,
    state,
    code_challenge: codeChallenge,
    code_challenge_method: "S256" as any,
  });
  const diagnosticUrl = formatOAuthDiagnosticUrl(launchUrl);
  console.log(`\nOpening Google sign-in in your browser.\nDiagnostic authorization URL (sensitive parameters redacted): ${diagnosticUrl}\n`);
  open(launchUrl);
  const code = await new Promise<string>((resolve, reject) => {
    const timer = setTimeout(() => {
      server.close();
      reject(new Error("Sign-in timed out"));
    }, timeoutMs);
    server.on("request", (req, res) => {
      const r = handleCallback(req.url, redirect, state);
      res.writeHead(r.status, { "Content-Type": "text/plain" }).end(r.body);
      if (!r.done) return;
      clearTimeout(timer);
      server.close();
      "code" in r.done ? resolve(r.done.code) : reject(new Error(r.done.error));
    });
  });
  const { tokens } = await oauth.getToken({ code, codeVerifier });
  if (!tokens.refresh_token)
    throw new Error("Google returned no refresh token. Remove the app's access at myaccount.google.com/permissions and run init again.");
  return tokens.refresh_token;
}
