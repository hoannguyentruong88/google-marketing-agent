import { lookup } from "node:dns/promises";
import { createHash } from "node:crypto";
import {
  summarizePublicSourceCollection,
  validatePublicSourceCollectionRequest,
  type PublicSourceCollectionRequest,
  type PublicSourceCollectionResult,
  type PublicSourceObservation,
} from "./source-collection.js";
import { validateResolvedPublicAddresses } from "./network-policy.js";
import { createPinnedPublicRequestPlan } from "./pinned-transport.js";
import { fetchPinnedPublicPage, type PinnedFetchResult } from "./pinned-http-client.js";

export interface PublicDnsResolver {
  resolve(hostname: string): Promise<string[]>;
}
export interface PublicPageFetcher {
  fetch(plan: ReturnType<typeof createPinnedPublicRequestPlan> extends { status: "READY"; plan: infer P } ? P : never): Promise<PinnedFetchResult>;
}
export interface PublicCollectionDependencies {
  resolver?: PublicDnsResolver;
  fetcher?: PublicPageFetcher;
  now?: () => Date;
}

/**
 * Executes a bounded public-source request. DNS is resolved once per URL and
 * the selected validated address is passed to the socket-pinned HTTP client.
 * Redirects are deliberately not followed: each redirect requires a new,
 * independently validated request plan and is reported as unavailable here.
 */
export async function collectPublicSourcePages(
  request: PublicSourceCollectionRequest,
  dependencies: PublicCollectionDependencies = {},
): Promise<PublicSourceCollectionResult> {
  const validation = validatePublicSourceCollectionRequest(request);
  if (validation.status !== "VALID") {
    return { requestId: request?.requestId ?? "", status: "REJECTED", observations: [], warnings: [validation.reason] };
  }

  const resolver = dependencies.resolver ?? {
    async resolve(hostname: string): Promise<string[]> {
      const records = await lookup(hostname, { all: true, verbatim: true });
      return records.map(record => record.address);
    },
  };
  const fetcher = dependencies.fetcher ?? { fetch: fetchPinnedPublicPage };
  const now = dependencies.now ?? (() => new Date());
  const observations: PublicSourceObservation[] = [];

  for (const url of validation.normalizedUrls) {
    const collectedAt = now().toISOString();
    try {
      const hostname = new URL(url).hostname;
      const addresses = await resolver.resolve(hostname);
      const dns = validateResolvedPublicAddresses(addresses);
      if (dns.status !== "ALLOW") {
        observations.push({ url, collectedAt, status: "blocked", limitation: dns.reason });
        continue;
      }
      const planned = createPinnedPublicRequestPlan(url, dns.addresses);
      if (planned.status !== "READY") {
        observations.push({ url, collectedAt, status: "blocked", limitation: planned.reason });
        continue;
      }
      const result = await fetcher.fetch(planned.plan);
      if (result.status !== "FETCHED") {
        observations.push({ url, collectedAt, status: "unavailable", limitation: result.reason });
        continue;
      }
      const contentSha256 = createHash("sha256").update(result.body).digest("hex");
      observations.push({
        url,
        collectedAt,
        status: "collected",
        contentType: result.response.contentType,
        contentSha256,
      });
    } catch (error) {
      observations.push({
        url,
        collectedAt,
        status: "unavailable",
        limitation: error instanceof Error ? error.message : "Public source request failed",
      });
    }
  }
  return summarizePublicSourceCollection(request.requestId, observations);
}
