import { createInterface } from "node:readline/promises";
import { stdin, stdout } from "node:process";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { Credentials, Profile, loadConfig, loadCredentials, saveConfig, saveCredentials, configPaths } from "../core/config.js";
import { DiscoveredAccount, discoverAccounts, liveDiscoverDeps } from "../core/discover.js";
import { redactString } from "../core/redaction.js";
import { signIn } from "./oauth.js";

/** Everything that touches the network, browser or terminal, so tests can swap it. */
export type InitDeps = {
  ask(question: string): Promise<string>;
  askSecret(question: string): Promise<string>;
  signIn(clientId: string, clientSecret: string): Promise<string>;
  discover(creds: Credentials): Promise<DiscoveredAccount[]>;
  log(line: string): void;
  close(): void;
};

export interface SecretInputStream extends NodeJS.ReadableStream {
  isTTY?: boolean;
  isRaw?: boolean;
  setRawMode?: (mode: boolean) => unknown;
}

export interface SecretOutputStream {
  write(chunk: string): unknown;
}

/**
 * Reads a secret from an interactive TTY without echoing characters.
 * Fails closed on non-TTY streams or terminals lacking raw-mode support (never silently falls back to visible echo).
 */
export async function readSecretFromStream(
  prompt: string,
  input: SecretInputStream = stdin,
  output: SecretOutputStream = stdout,
): Promise<string> {
  if (!input.isTTY || typeof input.setRawMode !== "function") {
    throw new Error(
      "Cannot read OAuth Client secret securely: an interactive TTY with hidden input support is required (refusing plaintext fallback).",
    );
  }

  const wasRaw = Boolean(input.isRaw);
  let rawModeRestored = false;
  const restoreRawMode = () => {
    if (rawModeRestored) return;
    rawModeRestored = true;
    try {
      input.setRawMode?.(wasRaw);
    } catch {
      // Best-effort terminal mode restoration.
    }
  };

  try {
    input.setRawMode(true);
  } catch {
    throw new Error(
      "Cannot enable hidden terminal input mode for OAuth Client secret (refusing plaintext fallback).",
    );
  }

  try {
    output.write(prompt);
  } catch (err) {
    restoreRawMode();
    throw err;
  }

  return new Promise<string>((resolvePromise, rejectPromise) => {
    const chars: string[] = [];
    let settled = false;

    const cleanup = () => {
      input.removeListener("data", onData);
      input.removeListener("error", onError);
      input.removeListener("end", onEnd);
      restoreRawMode();
      try {
        input.pause();
      } catch {
        // Best-effort pause.
      }
    };

    const finish = (value: string) => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        output.write("\n");
      } catch {
        // Best-effort newline after secret capture.
      }
      resolvePromise(value);
    };

    const fail = (message: string, writeNewline = false) => {
      if (settled) return;
      settled = true;
      chars.length = 0;
      cleanup();
      if (writeNewline) {
        try {
          output.write("\n");
        } catch {
          // Best-effort newline after cancellation.
        }
      }
      rejectPromise(new Error(message));
    };

    const onError = () => {
      fail("Failed to read OAuth Client secret from terminal.");
    };

    const onEnd = () => {
      fail("Terminal input closed before OAuth Client secret entry completed.");
    };

    const onData = (chunk: string | Buffer) => {
      const text = typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
      for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        const code = ch.charCodeAt(0);
        if (ch === "\r" || ch === "\n") {
          const secret = chars.join("");
          chars.length = 0;
          finish(secret);
          return;
        }
        if (ch === "\u0003") {
          fail("OAuth Client secret entry cancelled.", true);
          return;
        }
        if (ch === "\u0004") {
          const secret = chars.join("");
          chars.length = 0;
          finish(secret);
          return;
        }
        if (ch === "\u0008" || ch === "\u007f") {
          chars.pop();
          continue;
        }
        if (ch === "\u001b") {
          // Skip ANSI CSI escape sequences (e.g. arrow keys) without recording or echoing them.
          if (i + 1 < text.length && text[i + 1] === "[") {
            i += 2;
            while (i < text.length && !(text.charCodeAt(i) >= 0x40 && text.charCodeAt(i) <= 0x7e)) {
              i++;
            }
          }
          continue;
        }
        if (code < 0x20) {
          continue;
        }
        chars.push(ch);
      }
    };

    input.on("data", onData);
    input.on("error", onError);
    input.on("end", onEnd);
    input.resume();
  });
}

export function liveInitDeps(): InitDeps {
  let rl: ReturnType<typeof createInterface> | undefined;
  const ensureRl = () => {
    rl ??= createInterface({ input: stdin, output: stdout });
    return rl;
  };
  const closeRl = () => {
    if (rl) {
      rl.close();
      rl = undefined;
    }
  };
  return {
    ask: (q) => ensureRl().question(q),
    askSecret: async (q) => {
      // Detach readline listeners before hidden raw-mode capture so keystrokes are never echoed.
      closeRl();
      return readSecretFromStream(q, stdin, stdout);
    },
    signIn,
    discover: (c) => discoverAccounts(liveDiscoverDeps(c)),
    log: (line) => console.log(redactString(line, { boundary: "cli_output" }).value),
    close: closeRl,
  };
}

const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 24) || "account";

export async function addProfiles(d: InitDeps = liveInitDeps()): Promise<number> {
  try {
    const creds = loadCredentials();
    if (!creds) throw new Error("Not signed in. Run: npx google-marketing-agent init");
    const config = loadConfig();
    const accounts = (await d.discover(creds)).filter((a) => !a.manager);
    if (!accounts.length) {
      d.log("No Google Ads accounts reachable with this login.");
      return 1;
    }
    accounts.forEach((a, i) => d.log(`${i + 1}. ${a.name} (${a.id}, ${a.currency})${a.loginCustomerId ? ` via manager ${a.loginCustomerId}` : ""}`));
    const pick = (await d.ask("Accounts to add (e.g. 1,3 or all): ")).trim();
    const chosen = pick === "all" ? accounts : pick.split(",").map((n) => accounts[Number(n.trim()) - 1]).filter(Boolean);
    if (!chosen.length) {
      d.log("No accounts selected.");
      return 1;
    }
    for (const a of chosen) {
      const alias = (await d.ask(`Alias for ${a.name} [${slug(a.name)}]: `)).trim() || slug(a.name);
      if (!/^[a-z0-9][a-z0-9-]*$/.test(alias)) throw new Error(`Invalid alias "${alias}": use lowercase letters, digits and dashes`);
      const found = { customerId: a.id, currency: a.currency, timezone: a.timezone };
      const prior = Object.hasOwn(config.accounts, alias) ? config.accounts[alias] : undefined;
      if (prior) {
        // re-picking an existing alias refreshes only what discovery knows; everything else (writes, guardrails, geos...) stays
        config.accounts[alias] = { ...prior, ...found };
        if (a.loginCustomerId) config.accounts[alias].loginCustomerId = a.loginCustomerId;
        else delete config.accounts[alias].loginCustomerId;
        d.log(`Updated existing profile "${alias}" (kept your other settings).`);
        continue;
      }
      const profile: Profile = { ...found, writes: false };
      if (a.loginCustomerId) profile.loginCustomerId = a.loginCustomerId;
      const ga4 = (await d.ask("  GA4 property ID (Enter to skip): ")).trim();
      const gsc = (await d.ask("  Search Console site, e.g. sc-domain:example.com (Enter to skip): ")).trim();
      const gtm = (await d.ask("  Tag Manager container GTM-XXXX (Enter to skip): ")).trim();
      if (ga4) profile.ga4PropertyId = ga4;
      if (gsc) profile.gscSiteUrl = gsc;
      if (gtm) profile.gtmContainerId = gtm;
      config.accounts[alias] = profile;
      config.default ??= alias;
    }
    saveConfig(config);
    d.log(`\nSaved ${chosen.length} profile(s) to ${configPaths().accounts} (read-only). Next: npx google-marketing-agent doctor`);
    return 0;
  } finally {
    d.close();
  }
}

const SETUP_INTRO = `
google-marketing-agent uses your own Google Cloud OAuth client (one-time, about 10 minutes):
  1. console.cloud.google.com: create a project, enable "Google Ads API" (+ Analytics Data / Admin,
     Search Console, Tag Manager APIs if you use them)
  2. Google Ads API page in that project: apply for Explorer access (usually approved in minutes)
  3. OAuth consent screen: Internal (Workspace) or External + In production (Testing tokens expire in 7 days)
  4. Credentials → Create credentials → OAuth client ID → Desktop app → copy the ID and secret
Full guide: https://github.com/omarmfouad25/google-marketing-agent/blob/main/docs/setup.md
`;

export async function initCommand(flags: { serviceAccount?: string }, mk: () => InitDeps = liveInitDeps): Promise<number> {
  const serviceAccount = flags.serviceAccount && resolve(flags.serviceAccount);
  if (serviceAccount && !existsSync(serviceAccount)) throw new Error(`Service account key not found: ${serviceAccount}`);
  const d = mk();
  let existing: Credentials | undefined;
  try {
    existing = loadCredentials();
    const reuse = existing && (await d.ask("Reuse the saved OAuth client? [Y/n] ")).trim().toLowerCase() !== "n";
    if (!reuse) d.log(SETUP_INTRO);
    const clientId = reuse ? existing!.clientId : (await d.ask("OAuth Client ID: ")).trim();
    let clientSecret: string;
    if (reuse) {
      clientSecret = existing!.clientSecret;
    } else {
      if (typeof d.askSecret !== "function") {
        throw new Error(
          "Cannot read OAuth Client secret securely: secure hidden input handler is unavailable (refusing plaintext fallback).",
        );
      }
      clientSecret = (await d.askSecret("OAuth Client secret: ")).trim();
    }
    if (!clientId || !clientSecret) throw new Error("Client ID and secret are required (see docs/setup.md)");
    const refreshToken = await d.signIn(clientId, clientSecret);
    // the service account is stored as a path only; the key file itself is never read or copied
    saveCredentials({ clientId, clientSecret, refreshToken, serviceAccountKey: serviceAccount || existing?.serviceAccountKey });
    d.log(`Signed in. Credentials saved to ${configPaths().credentials}`);
  } catch (err) {
    d.close();
    throw err;
  }
  return addProfiles(d);
}
