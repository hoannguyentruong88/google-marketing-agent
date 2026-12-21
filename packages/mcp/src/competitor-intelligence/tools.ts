import { z } from "zod";
import type { Tool } from "../core/tool.js";
import { text } from "../core/tool.js";
import { assertEvidencePolicy } from "./evidence.js";
import { buildOpportunityMatrix } from "./compare.js";
import { parseStrictIsoTimestamp, validateEvidenceProvenance } from "./provenance-integrity.js";
import { renderMarkdownReport, findingsToCsv } from "./report.js";
import { normalizePublicHttpUrl } from "./url-safety.js";
import type { ComparisonDimensions, EvidenceFinding, ResearchRun } from "./types.js";

const competitorSchema = z.object({
  domain: z.string().min(1).max(253),
  label: z.string().max(100).optional(),
  landingPages: z.array(z.string().url()).max(10).optional(),
});
const findingSchema = z.object({
  id: z.string().min(1), category: z.string().min(1), claim: z.string().min(1), comparison: z.object({
    intent: z.string().trim().min(1).max(160), market: z.string().trim().min(1).max(80),
    device: z.enum(["desktop","mobile","tablet","all"]),
    dateRange: z.object({ start: z.string().date(), end: z.string().date() }),
    measurement: z.string().trim().min(1).max(160),
  }).optional(),
  sourcePlane: z.enum(["PUBLIC_COMPETITOR","CUSTOMER_GOOGLE_ACCOUNT","THIRD_PARTY_PROVIDER","USER_SUPPLIED"]),
  evidenceClass: z.enum(["VERIFIED","PUBLIC_OBSERVATION","THIRD_PARTY_ESTIMATE","INFERENCE","UNKNOWN"]),
  sourceName: z.string().min(1), sourceUrl: z.string().url().optional(), observedAt: z.string().datetime({ offset: true }).optional(),
  scope: z.enum(["competitor","customer","market"]), confidence: z.enum(["high","medium","low"]),
  provenance: z.object({
    sourceRecordId: z.string().trim().min(1).max(200),
    sourceType: z.enum(["google_ads","ga4","gsc","gtm","public_page","third_party","user_supplied"]),
    collectedAt: z.string().datetime({ offset: true }),
    coverageStatus: z.enum(["complete","partial","unknown"]),
    measurementDefinition: z.string().trim().min(1).max(200).optional(),
  }).optional(),
  limitations: z.array(z.string()).default([]),
}).superRefine((finding, context) => {
  if (finding.provenance && !finding.observedAt) {
    context.addIssue({
      code: z.ZodIssueCode.custom,
      path: ["observedAt"],
      message: "observedAt is required when provenance is supplied; do not substitute the processing time for the evidence observation time",
    });
  }
});
const findingsSchema = z.array(findingSchema).max(500);

function normalizeCompetitor(c: { domain: string; label?: string; landingPages?: string[] }) {
  const url = normalizePublicHttpUrl(c.domain);
  const pages = (c.landingPages ?? []).map((page) => normalizePublicHttpUrl(page).href);
  for (const page of pages) {
    if (new URL(page).origin !== url.origin) {
      throw new Error("Landing pages must be on the competitor's declared origin");
    }
  }
  return { ...c, domain: url.hostname, homepage: url.origin, landingPages: pages };
}

function validateComparisonDimensions(comparison: ComparisonDimensions): void {
  if (comparison.dateRange.start > comparison.dateRange.end) {
    throw new Error("Comparison dateRange.start must be on or before dateRange.end");
  }
}

function validateFindings(findings: EvidenceFinding[]): EvidenceFinding[] {
  const ids = new Set<string>();
  const normalizedFindings: EvidenceFinding[] = [];
  for (const finding of findings) {
    if (ids.has(finding.id)) throw new Error(`Duplicate evidence finding id: ${finding.id}`);
    ids.add(finding.id);
    assertEvidencePolicy(finding);
    if (finding.comparison) validateComparisonDimensions(finding.comparison);
    if (finding.sourceUrl) normalizePublicHttpUrl(finding.sourceUrl);
    if (finding.provenance) {
      const validation = validateEvidenceProvenance(finding);
      if (validation.status === "INVALID") {
        throw new Error(`Evidence ${finding.id} ${validation.reason}`);
      }
      if (validation.normalized.coverageStatus !== "complete" && finding.limitations.length === 0) {
        throw new Error(`Evidence ${finding.id} must document limitations when coverage is ${validation.normalized.coverageStatus}`);
      }
      const parsedObservedAt = parseStrictIsoTimestamp(finding.observedAt);
      if (!parsedObservedAt.ok) {
        throw new Error(`Evidence ${finding.id} observedAt is invalid: ${parsedObservedAt.reason}`);
      }
      normalizedFindings.push({
        ...finding,
        observedAt: parsedObservedAt.iso,
        provenance: validation.normalized,
        limitations: [...finding.limitations],
      });
    } else {
      const parsedObservedAt = parseStrictIsoTimestamp(finding.observedAt);
      if (!parsedObservedAt.ok) {
        throw new Error(`Evidence ${finding.id} observedAt is invalid: ${parsedObservedAt.reason}`);
      }
      normalizedFindings.push({
        ...finding,
        observedAt: parsedObservedAt.iso,
        limitations: [...finding.limitations],
      });
    }
  }
  return normalizedFindings;
}

export function registerCompetitorIntelligenceTools(tool: Tool) {
  tool("competitor_research", "Prepare and validate a public competitor research scope. This tool does not crawl websites or access competitor Google accounts; use the competitor-intelligence skill for source research.", {
    competitors: z.array(competitorSchema).min(1).max(5),
    modules: z.array(z.enum(["ads","website","tracking","landing_pages","keywords"])).default(["ads","website","tracking","landing_pages"]),
    country: z.string().length(2).optional(),
    locale: z.string().max(35).optional(),
  }, async (args) => {
    const normalized = args.competitors.map(normalizeCompetitor);
    return text(JSON.stringify({
      status: "SCOPE_READY_NOT_CRAWLED",
      competitors: normalized,
      modules: args.modules,
      market: { country: args.country, locale: args.locale },
      boundaries: [
        "Public observations only; no competitor Ads, GA4, GSC or private GTM access.",
        "No HTTP crawler or Ads Transparency Center API is implemented in this release.",
        "Use authorized customer Google tools only in a separately labelled customer evidence section.",
        "Do not infer competitor spend, budget, CPA, ROAS, revenue, conversion rate or bidding strategy."
      ]
    }, null, 2));
  }, { noAccount: true });

  tool("competitor_compare", "Build a conservative opportunity matrix from explicitly supplied evidence findings. Customer and competitor source planes remain separate.", {
    findings: findingsSchema,
  }, async (args) => {
    const findings = (args.findings as EvidenceFinding[]).map((finding) => {
      if (finding.provenance && !finding.observedAt) {
        throw new Error(`Evidence ${finding.id} observedAt is required when provenance is supplied`);
      }
      return {
        ...finding,
        observedAt: finding.observedAt ?? new Date().toISOString(),
        limitations: finding.limitations ?? [],
      };
    });
    const validated = validateFindings(findings);
    return text(JSON.stringify({ findings: validated.length, opportunities: buildOpportunityMatrix(validated) }, null, 2));
  }, { noAccount: true });

  tool("competitor_report", "Render a competitor intelligence report from supplied evidence as Markdown or CSV. No data is collected by this tool.", {
    competitors: z.array(competitorSchema).max(5).default([]),
    findings: findingsSchema,
    warnings: z.array(z.string()).default([]),
    format: z.enum(["markdown","csv"]).default("markdown"),
  }, async (args) => {
    const findings = (args.findings as EvidenceFinding[]).map((finding) => {
      if (finding.provenance && !finding.observedAt) {
        throw new Error(`Evidence ${finding.id} observedAt is required when provenance is supplied`);
      }
      return {
        ...finding,
        observedAt: finding.observedAt ?? new Date().toISOString(),
        limitations: finding.limitations ?? [],
      };
    });
    const validated = validateFindings(findings);
    const run: ResearchRun = {
      id: `ci-${Date.now()}`, createdAt: new Date().toISOString(),
      competitors: args.competitors.map(normalizeCompetitor),
      findings: validated, warnings: args.warnings,
      unavailableSources: [{ source: "Automated public-site crawler", reason: "Not implemented in this release" }, { source: "Ads Transparency Center API", reason: "No official API integration is configured" }]
    };
    const body = args.format === "csv" ? findingsToCsv(validated) : renderMarkdownReport(run, buildOpportunityMatrix(validated));
    return text(body);
  }, { noAccount: true });
}
