import { z } from "zod";
import type { Tool } from "../core/tool.js";
import { text } from "../core/tool.js";
import { buildOpportunityMatrix } from "./compare.js";
import { renderMarkdownReport, findingsToCsv } from "./report.js";
import { normalizePublicHttpUrl } from "./url-safety.js";
import type { EvidenceFinding, ResearchRun } from "./types.js";

const competitorSchema = z.object({
  domain: z.string().min(1).max(253),
  label: z.string().max(100).optional(),
  landingPages: z.array(z.string().url()).max(10).optional(),
});
const findingSchema = z.object({
  id: z.string().min(1), category: z.string().min(1), claim: z.string().min(1),
  sourcePlane: z.enum(["PUBLIC_COMPETITOR","CUSTOMER_GOOGLE_ACCOUNT","THIRD_PARTY_PROVIDER","USER_SUPPLIED"]),
  evidenceClass: z.enum(["VERIFIED","PUBLIC_OBSERVATION","THIRD_PARTY_ESTIMATE","INFERENCE","UNKNOWN"]),
  sourceName: z.string().min(1), sourceUrl: z.string().url().optional(), observedAt: z.string().datetime().optional(),
  scope: z.enum(["competitor","customer","market"]), confidence: z.enum(["high","medium","low"]),
  limitations: z.array(z.string()).default([]),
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

function validateFindings(findings: EvidenceFinding[]): void {
  const ids = new Set<string>();
  for (const finding of findings) {
    if (ids.has(finding.id)) throw new Error(`Duplicate evidence finding id: ${finding.id}`);
    ids.add(finding.id);
    if (finding.sourcePlane === "CUSTOMER_GOOGLE_ACCOUNT" && finding.scope !== "customer") {
      throw new Error("Customer Google account evidence must use customer scope");
    }
    if (finding.sourcePlane === "PUBLIC_COMPETITOR" && finding.scope !== "competitor") {
      throw new Error("Public competitor evidence must use competitor scope");
    }
    if (finding.scope === "competitor" && finding.sourcePlane === "CUSTOMER_GOOGLE_ACCOUNT") {
      throw new Error("Customer account data cannot be competitor-scoped");
    }
    if (finding.scope === "customer" && finding.sourcePlane === "PUBLIC_COMPETITOR") {
      throw new Error("Public competitor data cannot be customer-scoped");
    }
    if (finding.evidenceClass === "THIRD_PARTY_ESTIMATE" && finding.sourcePlane !== "THIRD_PARTY_PROVIDER") {
      throw new Error("Third-party estimates require THIRD_PARTY_PROVIDER");
    }
    if (finding.sourceUrl) normalizePublicHttpUrl(finding.sourceUrl);
    if (finding.scope === "competitor" && finding.sourcePlane === "PUBLIC_COMPETITOR" &&
      new RegExp("\\b(spend|budget|cpa|roas|revenue|conversion rate|bid strategy)\\b", "i").test(finding.claim)) {
      throw new Error("Public observations cannot substantiate competitor financial or performance KPIs");
    }
  }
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
    const findings = (args.findings as EvidenceFinding[]).map((finding) => ({
      ...finding,
      observedAt: finding.observedAt ?? new Date().toISOString(),
      limitations: finding.limitations ?? [],
    }));
    validateFindings(findings);
    return text(JSON.stringify({ findings: findings.length, opportunities: buildOpportunityMatrix(findings) }, null, 2));
  }, { noAccount: true });

  tool("competitor_report", "Render a competitor intelligence report from supplied evidence as Markdown or CSV. No data is collected by this tool.", {
    competitors: z.array(competitorSchema).max(5).default([]),
    findings: findingsSchema,
    warnings: z.array(z.string()).default([]),
    format: z.enum(["markdown","csv"]).default("markdown"),
  }, async (args) => {
    const findings = (args.findings as EvidenceFinding[]).map((finding) => ({
      ...finding,
      observedAt: finding.observedAt ?? new Date().toISOString(),
      limitations: finding.limitations ?? [],
    }));
    validateFindings(findings);
    const run: ResearchRun = {
      id: `ci-${Date.now()}`, createdAt: new Date().toISOString(),
      competitors: args.competitors.map(normalizeCompetitor),
      findings, warnings: args.warnings,
      unavailableSources: [{ source: "Automated public-site crawler", reason: "Not implemented in this release" }, { source: "Ads Transparency Center API", reason: "No official API integration is configured" }]
    };
    const body = args.format === "csv" ? findingsToCsv(findings) : renderMarkdownReport(run, buildOpportunityMatrix(findings));
    return text(body);
  }, { noAccount: true });
}