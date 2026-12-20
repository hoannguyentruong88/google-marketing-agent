const BLOCKED_HOSTS = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
]);

const BLOCKED_SUFFIXES = [
  ".localhost",
  ".local",
  ".localdomain",
  ".internal",
  ".home.arpa",
  ".intranet",
  ".corp",
  ".lan",
];

function isPrivateIpv4(host: string): boolean {
  const p = host.split(".");
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return false;
  const [a, b, c] = p.map(Number);
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) || (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113) || a >= 224;
}

function isBlockedIpv6(host: string): boolean {
  const h = host.toLowerCase().replace("[", "").replace("]", "");
  return h === "::" || h === "::1" || h.startsWith("fe8") || h.startsWith("fe9") ||
    h.startsWith("fea") || h.startsWith("feb") || /^f[cd][0-9a-f:]*$/i.test(h) ||
    h.startsWith("ff") || h.startsWith("::ffff:");
}

/** Parsing/hostname guard only. A future HTTP transport must validate DNS answers and every redirect hop. */
export function normalizePublicHttpUrl(input: string): URL {
  if (typeof input !== "string" || !input.trim()) throw new Error("Invalid URL");
  let url: URL;
  try {
    url = new URL(input.includes("://") ? input : "https://" + input);
  } catch {
    throw new Error("Invalid URL");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error("Only http and https URLs are allowed");
  if (url.username || url.password) throw new Error("Credentials in URLs are not allowed");
  if (url.port && !["80", "443"].includes(url.port)) throw new Error("Non-standard ports are not allowed");
  const rawHost = url.hostname.toLowerCase().replace("[", "").replace("]", "");
  if (!rawHost) throw new Error("Local hostnames are not allowed");
  if (rawHost.endsWith(".")) {
    throw new Error("Trailing-dot hostnames are not allowed");
  }
  if (isPrivateIpv4(rawHost) || isBlockedIpv6(rawHost) || rawHost.includes(":") || /^\d+(\.\d+){3}$/.test(rawHost)) {
    throw new Error("IP literals and private/reserved hosts are not allowed");
  }
  const canonicalHost = rawHost.replace(/\.+$/, "");
  if (
    !canonicalHost ||
    !canonicalHost.includes(".") ||
    BLOCKED_HOSTS.has(canonicalHost) ||
    BLOCKED_SUFFIXES.some((suffix) => canonicalHost.endsWith(suffix))
  ) {
    throw new Error("Local and internal hostnames are not allowed");
  }
  const labels = canonicalHost.split(".");
  if (labels.some((label) => !label || label.length > 63 || label.startsWith("-") || label.endsWith("-"))) {
    throw new Error("Invalid hostname labels");
  }
  url.hash = "";
  return url;
}

export const PUBLIC_FETCH_LIMITS = Object.freeze({ timeoutMs: 8000, maxRedirects: 5, maxBytes: 1048576, maxCompetitors: 5, maxPagesPerCompetitor: 10, concurrency: 2 });
