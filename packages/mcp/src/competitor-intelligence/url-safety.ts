const BLOCKED_HOSTS = new Set(["localhost", "localhost.localdomain"]);
function isPrivateIpv4(host: string): boolean {
  const p = host.split(".");
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return false;
  const [a,b,c] = p.map(Number);
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) || (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 198 && (b === 18 || b === 19 || b === 51 && c === 100)) ||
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
  let url: URL;
  try { url = new URL(input.includes("://") ? input : "https://" + input); } catch { throw new Error("Invalid URL"); }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error("Only http and https URLs are allowed");
  if (url.username || url.password) throw new Error("Credentials in URLs are not allowed");
  if (url.port && !["80","443"].includes(url.port)) throw new Error("Non-standard ports are not allowed");
  const host = url.hostname.toLowerCase().replace("[", "").replace("]", "");
  if (!host || BLOCKED_HOSTS.has(host) || host.endsWith(".localhost") || host.endsWith(".local")) throw new Error("Local hostnames are not allowed");
  if (isPrivateIpv4(host) || isBlockedIpv6(host) || host.includes(":") || /^\d+(\.\d+){3}$/.test(host)) {
    throw new Error("IP literals and private/reserved hosts are not allowed");
  }
  url.hash = "";
  return url;
}
export const PUBLIC_FETCH_LIMITS = Object.freeze({ timeoutMs: 8000, maxRedirects: 5, maxBytes: 1048576, maxCompetitors: 5, maxPagesPerCompetitor: 10, concurrency: 2 });
