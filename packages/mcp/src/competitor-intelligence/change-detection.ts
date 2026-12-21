import { createHash } from "node:crypto";
import { normalizePublicHttpUrl, PUBLIC_FETCH_LIMITS } from "./url-safety.js";
import { parseStrictIsoTimestamp } from "./provenance-integrity.js";
import { canonicalizeJson } from "./integrity.js";

export interface PublicPageSnapshotInput {
  snapshotId: string;
  url: string;
  observedAt: string;
  html: string;
}

export interface NormalizedCtaElement {
  text: string;
  target: string | null;
}

export interface NormalizedPageMetadata {
  title: string | null;
  metaDescription: string | null;
  ogTitle: string | null;
  ogDescription: string | null;
  canonicalUrl: string | null;
  headings: string[];
  ctaTexts: string[];
  ctaTargets: NormalizedCtaElement[];
  imageAlts: string[];
  structuredDataJsonLd: string[];
  visibleText: string;
}

export interface PublicPageFingerprint {
  snapshotId: string;
  normalizedUrl: string;
  observedAt: string;
  rawContentSha256: string;
  meaningfulContentSha256: string;
  metadata: NormalizedPageMetadata;
}

export interface PageFieldChange {
  field:
    | "title"
    | "metaDescription"
    | "ogTitle"
    | "ogDescription"
    | "canonicalUrl"
    | "headings"
    | "ctaTexts"
    | "ctaTargets"
    | "imageAlts"
    | "structuredDataJsonLd"
    | "visibleText";
  before: unknown;
  after: unknown;
}

export type ChangeDetectionStatus = "UNCHANGED" | "NOISE_ONLY" | "MEANINGFUL_CHANGE";

export interface CompetitorPageChangeReport {
  status: ChangeDetectionStatus;
  normalizedUrl: string;
  before: {
    snapshotId: string;
    observedAt: string;
    rawContentSha256: string;
    meaningfulContentSha256: string;
  };
  after: {
    snapshotId: string;
    observedAt: string;
    rawContentSha256: string;
    meaningfulContentSha256: string;
  };
  changes: PageFieldChange[];
  rationale: string;
  limitations: string[];
}

export const TRACKING_QUERY_PARAMS = new Set([
  "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id",
  "gclid", "gbraid", "wbraid", "fbclid", "msclkid", "ttclid", "_ga", "_gl",
  "mc_cid", "mc_eid", "ref", "v", "ver", "version", "_t", "cb", "cachebuster", "ts", "timestamp",
]);

function sha256Hex(content: string): string {
  return createHash("sha256").update(content, "utf8").digest("hex");
}

function decodeBasicEntities(text: string): string {
  return text
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'");
}

function normalizeWhitespace(text: string): string {
  return decodeBasicEntities(text).replace(/\s+/g, " ").trim();
}

function stripTags(html: string): string {
  return normalizeWhitespace(html.replace(/<[^>]+>/g, " "));
}

function stripNoiseBlocks(html: string): string {
  return html
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, " ")
    .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, " ");
}

function parseTagAttributes(tag: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  const attrRegex = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;
  let match: RegExpExecArray | null;
  while ((match = attrRegex.exec(tag)) !== null) {
    attrs[match[1].toLowerCase()] = decodeBasicEntities(match[2] ?? match[3] ?? match[4] ?? "").trim();
  }
  return attrs;
}

export function stripTrackingParamsFromUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    parsed.hash = "";
    parsed.hostname = parsed.hostname.toLowerCase();
    for (const key of [...parsed.searchParams.keys()]) {
      if (TRACKING_QUERY_PARAMS.has(key.toLowerCase())) {
        parsed.searchParams.delete(key);
      }
    }
    parsed.searchParams.sort();
    return parsed.href;
  } catch {
    return rawUrl.trim();
  }
}

function normalizeTargetHref(rawHref: string | undefined, baseOrigin?: string): string | null {
  if (!rawHref) return null;
  const trimmed = rawHref.trim();
  if (!trimmed || trimmed.startsWith("#") || /^javascript:/i.test(trimmed)) return null;
  try {
    const resolved = baseOrigin ? new URL(trimmed, baseOrigin) : new URL(trimmed);
    return stripTrackingParamsFromUrl(resolved.href);
  } catch {
    const [pathOnly, query] = trimmed.split("?");
    if (!query) return pathOnly;
    const params = new URLSearchParams(query);
    for (const key of [...params.keys()]) {
      if (TRACKING_QUERY_PARAMS.has(key.toLowerCase())) params.delete(key);
    }
    params.sort();
    const qs = params.toString();
    return qs ? `${pathOnly}?${qs}` : pathOnly;
  }
}

function extractMetaContent(html: string, keyAttr: "name" | "property", expectedValue: string): string | null {
  const metaRegex = /<meta\b[^>]*>/gi;
  let match: RegExpExecArray | null;
  while ((match = metaRegex.exec(html)) !== null) {
    const attrs = parseTagAttributes(match[0]);
    if ((attrs[keyAttr] ?? "").toLowerCase() === expectedValue.toLowerCase() && attrs.content !== undefined) {
      const value = normalizeWhitespace(attrs.content);
      return value.length > 0 ? value : null;
    }
  }
  return null;
}

function extractCanonicalUrl(html: string): string | null {
  const linkRegex = /<link\b[^>]*>/gi;
  let match: RegExpExecArray | null;
  while ((match = linkRegex.exec(html)) !== null) {
    const attrs = parseTagAttributes(match[0]);
    const relTokens = (attrs.rel ?? "").toLowerCase().split(/\s+/);
    if (relTokens.includes("canonical") && attrs.href) {
      return stripTrackingParamsFromUrl(attrs.href);
    }
  }
  return null;
}

function extractJsonLdBlocks(html: string): string[] {
  const withoutComments = html.replace(/<!--[\s\S]*?-->/g, " ");
  const scriptRegex = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  const blocks: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = scriptRegex.exec(withoutComments)) !== null) {
    const attrs = parseTagAttributes(`<script ${match[1]}>`);
    const type = (attrs.type ?? "").toLowerCase().split(";")[0].trim();
    if (type !== "application/ld+json") continue;
    const rawBody = match[2].trim();
    if (!rawBody) continue;
    try {
      const parsed = JSON.parse(rawBody);
      blocks.push(canonicalizeJson(parsed));
    } catch {
      blocks.push(normalizeWhitespace(rawBody));
    }
  }
  return [...new Set(blocks)].sort((a, b) => a.localeCompare(b));
}

export function assertHtmlByteLimit(html: string): void {
  if (typeof html !== "string") {
    throw new Error("HTML input must be a string");
  }
  if (Buffer.byteLength(html, "utf8") > PUBLIC_FETCH_LIMITS.maxBytes) {
    throw new Error(`HTML input exceeds maximum permitted byte limit (${PUBLIC_FETCH_LIMITS.maxBytes} bytes)`);
  }
}

export function extractPublicPageMetadata(html: string, baseOrigin?: string): NormalizedPageMetadata {
  assertHtmlByteLimit(html);
  const structuredDataJsonLd = extractJsonLdBlocks(html);
  const cleanHtml = stripNoiseBlocks(html);

  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(cleanHtml);
  const title = titleMatch ? (normalizeWhitespace(titleMatch[1]) || null) : null;

  const metaDescription = extractMetaContent(cleanHtml, "name", "description");
  const ogTitle = extractMetaContent(cleanHtml, "property", "og:title");
  const ogDescription = extractMetaContent(cleanHtml, "property", "og:description");
  const canonicalUrl = extractCanonicalUrl(cleanHtml);

  const headings: string[] = [];
  const headingRegex = /<h[1-3]\b[^>]*>([\s\S]*?)<\/h[1-3]>/gi;
  let hMatch: RegExpExecArray | null;
  while ((hMatch = headingRegex.exec(cleanHtml)) !== null) {
    const text = stripTags(hMatch[1]);
    if (text) headings.push(text);
  }

  const ctaTexts: string[] = [];
  const ctaTargetsMap = new Map<string, NormalizedCtaElement>();
  const ctaRegex = /<(button|a)\b([^>]*)>([\s\S]*?)<\/\1>/gi;
  let cMatch: RegExpExecArray | null;
  while ((cMatch = ctaRegex.exec(cleanHtml)) !== null) {
    const tagName = cMatch[1].toLowerCase();
    const attrs = parseTagAttributes(`<${tagName} ${cMatch[2]}>`);
    const text = stripTags(cMatch[3]) || normalizeWhitespace(attrs["aria-label"] ?? "");
    const target = tagName === "a" ? normalizeTargetHref(attrs.href, baseOrigin) : null;
    if (text && text.length <= 80) {
      ctaTexts.push(text);
      const key = `${text}\u0000${target ?? ""}`;
      ctaTargetsMap.set(key, { text, target });
    }
  }

  // Extract <input type="submit|button" value="..."> CTA labels as well.
  const inputRegex = /<input\b[^>]*>/gi;
  let iMatch: RegExpExecArray | null;
  while ((iMatch = inputRegex.exec(cleanHtml)) !== null) {
    const attrs = parseTagAttributes(iMatch[0]);
    const inputType = (attrs.type ?? "").toLowerCase();
    if (inputType === "submit" || inputType === "button") {
      const label = normalizeWhitespace(attrs.value ?? attrs["aria-label"] ?? "");
      if (label && label.length <= 80) {
        ctaTexts.push(label);
        const key = `${label}\u0000`;
        ctaTargetsMap.set(key, { text: label, target: null });
      }
    }
  }

  const imageAltsSet = new Set<string>();
  const imgRegex = /<img\b[^>]*>/gi;
  let imgMatch: RegExpExecArray | null;
  while ((imgMatch = imgRegex.exec(cleanHtml)) !== null) {
    const attrs = parseTagAttributes(imgMatch[0]);
    const alt = normalizeWhitespace(attrs.alt ?? "");
    if (alt) imageAltsSet.add(alt);
  }

  const bodyMatch = /<body\b[^>]*>([\s\S]*?)<\/body>/i.exec(cleanHtml);
  const bodySection = bodyMatch ? bodyMatch[1] : cleanHtml.replace(/<head\b[^>]*>[\s\S]*?<\/head>/i, " ");
  const visibleText = stripTags(bodySection);

  const ctaTargets = [...ctaTargetsMap.values()].sort((a, b) =>
    a.text.localeCompare(b.text) || (a.target ?? "").localeCompare(b.target ?? ""),
  );

  return {
    title,
    metaDescription,
    ogTitle,
    ogDescription,
    canonicalUrl,
    headings,
    ctaTexts: [...new Set(ctaTexts)],
    ctaTargets,
    imageAlts: [...imageAltsSet].sort((a, b) => a.localeCompare(b)),
    structuredDataJsonLd,
    visibleText,
  };
}

/**
 * Computes deterministic raw and noise-filtered meaningful fingerprints for a public HTML snapshot.
 */
export function fingerprintPublicPageSnapshot(input: PublicPageSnapshotInput): PublicPageFingerprint {
  if (!input || typeof input !== "object") {
    throw new Error("Public page snapshot input must be an object");
  }
  if (typeof input.snapshotId !== "string" || !input.snapshotId.trim()) {
    throw new Error("snapshotId must be a non-empty string");
  }
  const normalizedUrlObj = normalizePublicHttpUrl(input.url);
  const normalizedUrl = stripTrackingParamsFromUrl(normalizedUrlObj.href);
  const parsedTime = parseStrictIsoTimestamp(input.observedAt);
  if (!parsedTime.ok) {
    throw new Error(`Invalid snapshot observedAt timestamp: ${parsedTime.reason}`);
  }
  assertHtmlByteLimit(input.html);

  const metadata = extractPublicPageMetadata(input.html, normalizedUrlObj.origin);
  const canonicalMeaningfulPayload = canonicalizeJson({
    version: "public-page-fingerprint-v2",
    title: metadata.title,
    metaDescription: metadata.metaDescription,
    ogTitle: metadata.ogTitle,
    ogDescription: metadata.ogDescription,
    canonicalUrl: metadata.canonicalUrl,
    headings: metadata.headings,
    ctaTexts: metadata.ctaTexts,
    ctaTargets: metadata.ctaTargets,
    imageAlts: metadata.imageAlts,
    structuredDataJsonLd: metadata.structuredDataJsonLd,
    visibleText: metadata.visibleText,
  });

  return {
    snapshotId: input.snapshotId.trim(),
    normalizedUrl,
    observedAt: parsedTime.iso,
    rawContentSha256: sha256Hex(input.html),
    meaningfulContentSha256: sha256Hex(canonicalMeaningfulPayload),
    metadata,
  };
}

/**
 * Compares two snapshots of the same public URL and distinguishes meaningful page/metadata changes
 * from insignificant HTML formatting or tracking/script noise.
 */
export function detectCompetitorPageChanges(
  beforeInput: PublicPageSnapshotInput,
  afterInput: PublicPageSnapshotInput,
): CompetitorPageChangeReport {
  const before = fingerprintPublicPageSnapshot(beforeInput);
  const after = fingerprintPublicPageSnapshot(afterInput);

  if (before.normalizedUrl !== after.normalizedUrl) {
    throw new Error(`Cannot compare snapshots from different URLs (${before.normalizedUrl} vs ${after.normalizedUrl})`);
  }
  if (Date.parse(after.observedAt) < Date.parse(before.observedAt)) {
    throw new Error("after snapshot observedAt cannot precede before snapshot observedAt");
  }

  const beforeSummary = {
    snapshotId: before.snapshotId,
    observedAt: before.observedAt,
    rawContentSha256: before.rawContentSha256,
    meaningfulContentSha256: before.meaningfulContentSha256,
  };
  const afterSummary = {
    snapshotId: after.snapshotId,
    observedAt: after.observedAt,
    rawContentSha256: after.rawContentSha256,
    meaningfulContentSha256: after.meaningfulContentSha256,
  };

  if (before.meaningfulContentSha256 === after.meaningfulContentSha256) {
    const isExactRawMatch = before.rawContentSha256 === after.rawContentSha256;
    return {
      status: isExactRawMatch ? "UNCHANGED" : "NOISE_ONLY",
      normalizedUrl: before.normalizedUrl,
      before: beforeSummary,
      after: afterSummary,
      changes: [],
      rationale: isExactRawMatch
        ? "Raw and meaningful content fingerprints are identical."
        : "Raw HTML changed, but normalized title, metadata, headings, CTAs, targets, image alts, JSON-LD, and visible content are identical (classified as HTML/tracking noise).",
      limitations: [
        "Change detection inspects supplied public HTML snapshots only; client-side rendered changes not present in HTML are not observed.",
      ],
    };
  }

  const fields: Array<PageFieldChange["field"]> = [
    "title",
    "metaDescription",
    "ogTitle",
    "ogDescription",
    "canonicalUrl",
    "headings",
    "ctaTexts",
    "ctaTargets",
    "imageAlts",
    "structuredDataJsonLd",
    "visibleText",
  ];
  const changes: PageFieldChange[] = [];
  for (const field of fields) {
    const prev = before.metadata[field];
    const next = after.metadata[field];
    if (canonicalizeJson(prev) !== canonicalizeJson(next)) {
      changes.push({ field, before: prev, after: next });
    }
  }

  return {
    status: "MEANINGFUL_CHANGE",
    normalizedUrl: before.normalizedUrl,
    before: beforeSummary,
    after: afterSummary,
    changes,
    rationale: `Detected meaningful change(s) across ${changes.length} normalized page field(s): ${changes.map(c => c.field).join(", ")}.`,
    limitations: [
      "Public page changes do not reveal competitor conversion rate, ad spend, or business impact.",
    ],
  };
}
