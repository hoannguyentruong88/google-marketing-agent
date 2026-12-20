import { normalizePublicHttpUrl } from "./url-safety.js";
import { createFinding } from "./evidence.js";
import { parseStrictIsoTimestamp } from "./provenance-integrity.js";

export interface PublicSourceCollectionRequest {
  requestId: string;
  competitorDomain: string;
  urls: string[];
  requestedAt: string;
  purpose: "landing_page_observation" | "public_metadata";
}

export interface PublicSourceObservation {
  url: string;
  collectedAt: string;
  status: "collected" | "unavailable" | "blocked";
  contentType?: string;
  contentSha256?: string;
  title?: string;
  limitation?: string;
}

export interface PublicSourceCollectionResult {
  requestId: string;
  status: "COMPLETE" | "PARTIAL" | "UNAVAILABLE" | "REJECTED";
  observations: PublicSourceObservation[];
  warnings: string[];
}

export type CollectionRequestValidation =
  | { status: "VALID"; normalizedDomain: string; normalizedUrls: string[] }
  | { status: "INVALID"; reason: string };

/**
 * Validates a bounded public-source collection request without performing
 * network I/O. Network transports must separately enforce DNS/IP checks,
 * redirect-hop validation, byte/time limits, and response-content handling.
 */
export function validatePublicSourceCollectionRequest(
  request: PublicSourceCollectionRequest,
): CollectionRequestValidation {
  if (!request || typeof request.requestId !== "string" || request.requestId.trim().length === 0 ||
      typeof request.competitorDomain !== "string" ||
      !Array.isArray(request.urls) || request.urls.length === 0 || request.urls.length > 10 ||
      typeof request.requestedAt !== "string" || !Number.isFinite(Date.parse(request.requestedAt)) ||
      !["landing_page_observation", "public_metadata"].includes(request.purpose)) {
    return { status: "INVALID", reason: "Collection request fields or limits are invalid" };
  }
  try {
    const domainUrl = normalizePublicHttpUrl(request.competitorDomain);
    const normalizedDomain = domainUrl.hostname.toLowerCase();
    const normalizedUrls = request.urls.map(raw => {
      const url = normalizePublicHttpUrl(raw);
      if (url.hostname.toLowerCase() !== normalizedDomain) {
        throw new Error("Every requested URL must remain on the competitor's exact origin host");
      }
      return url.toString();
    });
    if (new Set(normalizedUrls).size !== normalizedUrls.length) {
      return { status: "INVALID", reason: "Duplicate collection URLs are not allowed" };
    }
    return { status: "VALID", normalizedDomain, normalizedUrls };
  } catch (error) {
    return { status: "INVALID", reason: error instanceof Error ? error.message : "Collection request URL is invalid" };
  }
}

export function summarizePublicSourceCollection(
  requestId: string,
  observations: PublicSourceObservation[],
): PublicSourceCollectionResult {
  if (typeof requestId !== "string" || requestId.trim().length === 0 || !Array.isArray(observations)) {
    return { requestId: typeof requestId === "string" ? requestId : "", status: "REJECTED", observations: [], warnings: ["Invalid collection result input"] };
  }
  if (observations.length === 0) {
    return { requestId, status: "UNAVAILABLE", observations: [], warnings: ["No public source observations were returned"] };
  }
  const urls = new Set<string>();
  for (const item of observations) {
    if (!item || typeof item.url !== "string" || !Number.isFinite(Date.parse(item.collectedAt)) ||
        !["collected", "unavailable", "blocked"].includes(item.status)) {
      return { requestId, status: "REJECTED", observations: [], warnings: ["Observation metadata is invalid"] };
    }
    try { normalizePublicHttpUrl(item.url); } catch {
      return { requestId, status: "REJECTED", observations: [], warnings: ["Observation URL is not a permitted public HTTP(S) URL"] };
    }
    if (urls.has(item.url)) {
      return { requestId, status: "REJECTED", observations: [], warnings: ["Duplicate observation URL"] };
    }
    urls.add(item.url);
    if (item.status === "collected" && item.contentSha256 !== undefined && !/^[a-f0-9]{64}$/.test(item.contentSha256)) {
      return { requestId, status: "REJECTED", observations: [], warnings: ["Observation content digest is invalid"] };
    }
  }
  const collected = observations.filter(item => item.status === "collected").length;
  const blocked = observations.filter(item => item.status === "blocked").length;
  const unavailable = observations.length - collected;
  const warnings = observations.filter(item => item.status !== "collected")
    .map(item => item.limitation ?? `Source ${item.url} was ${item.status}`);
  if (collected === 0) return { requestId, status: blocked === observations.length ? "REJECTED" : "UNAVAILABLE", observations, warnings };
  return { requestId, status: unavailable === 0 ? "COMPLETE" : "PARTIAL", observations, warnings };
}

export function createPublicPageFinding(input: {
  id: string;
  category: string;
  claim: string;
  sourceName: string;
  observation: PublicSourceObservation;
  confidence?: "high" | "medium" | "low";
  limitations?: string[];
}): import("./types.js").EvidenceFinding {
  if (!input || !input.observation || input.observation.status !== "collected") {
    throw new Error("Only successfully collected public observations can become evidence findings");
  }
  if (!/^[a-f0-9]{64}$/.test(input.observation.contentSha256 ?? "")) {
    throw new Error("A SHA-256 content digest is required for public page evidence");
  }
  const parsedCollectedAt = parseStrictIsoTimestamp(input.observation.collectedAt);
  if (!parsedCollectedAt.ok) {
    throw new Error(`Public observation timestamp is invalid: ${parsedCollectedAt.reason}`);
  }
  return createFinding({
    id: input.id,
    category: input.category,
    claim: input.claim,
    sourcePlane: "PUBLIC_COMPETITOR",
    evidenceClass: "PUBLIC_OBSERVATION",
    sourceName: input.sourceName,
    sourceUrl: input.observation.url,
    observedAt: new Date(parsedCollectedAt.epochMs),
    scope: "competitor",
    confidence: input.confidence ?? "low",
    limitations: input.limitations ?? ["Public page observation does not reveal private competitor advertising or analytics metrics"],
  });
}
