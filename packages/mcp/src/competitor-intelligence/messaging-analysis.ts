import {
  detectCompetitorPageChanges,
  fingerprintPublicPageSnapshot,
  type PublicPageSnapshotInput,
} from "./change-detection.js";

export type CtaCategory =
  | "free_trial"
  | "book_demo"
  | "pricing_quote"
  | "signup_buy"
  | "download_resource"
  | "contact_sales"
  | "other";

export type MessagingTheme =
  | "enterprise"
  | "self_serve"
  | "pricing_discount"
  | "ai_automation"
  | "security_compliance"
  | "speed_efficiency";

export interface ClassifiedCta {
  text: string;
  category: CtaCategory;
}

export interface MessagingChangeAnalysis {
  normalizedUrl: string;
  changeStatus: "UNCHANGED" | "NOISE_ONLY" | "MEANINGFUL_CHANGE";
  beforeObservedAt: string;
  afterObservedAt: string;
  beforeFingerprint: string;
  afterFingerprint: string;
  headlineChanged: boolean;
  beforeHeadlines: string[];
  afterHeadlines: string[];
  addedCtas: ClassifiedCta[];
  removedCtas: ClassifiedCta[];
  unchangedCtas: ClassifiedCta[];
  ctaCategoriesAdded: CtaCategory[];
  ctaCategoriesRemoved: CtaCategory[];
  themesAdded: MessagingTheme[];
  themesRemoved: MessagingTheme[];
  summary: string;
  limitations: string[];
}

const THEME_PATTERNS: Record<MessagingTheme, RegExp> = {
  enterprise: /\b(enterprise|custom plan|dedicated support|sla|global scale)\b/i,
  self_serve: /\b(self[- ]serve|free forever|no credit card|instant setup|start free)\b/i,
  pricing_discount: /\b(save \d+%|discount|off annual|transparent pricing|starting at)\b/i,
  ai_automation: /\b(ai[- ]powered|artificial intelligence|automated|copilot|workflow automation)\b/i,
  security_compliance: /\b(soc\s*2|iso\s*27001|gdpr|hipaa|enterprise security|zero trust)\b/i,
  speed_efficiency: /\b(faster|in minutes|save time|instant|real[- ]time)\b/i,
};

export function classifyCtaText(text: string): CtaCategory {
  const lower = text.trim().toLowerCase();
  if (/\b(free trial|try free|try for free|start free)\b/.test(lower)) return "free_trial";
  if (/\b(book a demo|request a? ?demo|schedule a? ?demo|watch demo|get a demo)\b/.test(lower)) return "book_demo";
  if (/\b(quote|pricing|see plans|view plans|custom pricing)\b/.test(lower)) return "pricing_quote";
  if (/\b(contact sales|talk to sales|speak with sales)\b/.test(lower)) return "contact_sales";
  if (/\b(download|whitepaper|ebook|guide|template|report)\b/.test(lower)) return "download_resource";
  if (/\b(sign up|get started|buy now|subscribe|create account)\b/.test(lower)) return "signup_buy";
  return "other";
}

function detectThemes(text: string): MessagingTheme[] {
  const found: MessagingTheme[] = [];
  for (const theme of Object.keys(THEME_PATTERNS) as MessagingTheme[]) {
    if (THEME_PATTERNS[theme].test(text)) found.push(theme);
  }
  return found.sort((a, b) => a.localeCompare(b));
}

/**
 * Analyzes CTA and messaging changes between two public snapshots of the same competitor page.
 * Ignores HTML/tracking noise and never infers competitor conversion rates from copy changes.
 */
export function analyzeCtaAndMessagingChanges(
  beforeInput: PublicPageSnapshotInput,
  afterInput: PublicPageSnapshotInput,
): MessagingChangeAnalysis {
  const changeReport = detectCompetitorPageChanges(beforeInput, afterInput);
  const beforeFp = fingerprintPublicPageSnapshot(beforeInput);
  const afterFp = fingerprintPublicPageSnapshot(afterInput);

  const beforeCtaSet = new Set(beforeFp.metadata.ctaTexts);
  const afterCtaSet = new Set(afterFp.metadata.ctaTexts);

  const addedCtas = [...afterCtaSet]
    .filter(c => !beforeCtaSet.has(c))
    .sort((a, b) => a.localeCompare(b))
    .map(text => ({ text, category: classifyCtaText(text) }));
  const removedCtas = [...beforeCtaSet]
    .filter(c => !afterCtaSet.has(c))
    .sort((a, b) => a.localeCompare(b))
    .map(text => ({ text, category: classifyCtaText(text) }));
  const unchangedCtas = [...afterCtaSet]
    .filter(c => beforeCtaSet.has(c))
    .sort((a, b) => a.localeCompare(b))
    .map(text => ({ text, category: classifyCtaText(text) }));

  const beforeCats = new Set(beforeFp.metadata.ctaTexts.map(classifyCtaText));
  const afterCats = new Set(afterFp.metadata.ctaTexts.map(classifyCtaText));
  const ctaCategoriesAdded = [...afterCats].filter(c => !beforeCats.has(c)).sort();
  const ctaCategoriesRemoved = [...beforeCats].filter(c => !afterCats.has(c)).sort();

  const beforeThemes = new Set(detectThemes(`${beforeFp.metadata.title ?? ""} ${beforeFp.metadata.visibleText}`));
  const afterThemes = new Set(detectThemes(`${afterFp.metadata.title ?? ""} ${afterFp.metadata.visibleText}`));
  const themesAdded = [...afterThemes].filter(t => !beforeThemes.has(t)).sort();
  const themesRemoved = [...beforeThemes].filter(t => !afterThemes.has(t)).sort();

  const headlineChanged = JSON.stringify(beforeFp.metadata.headings) !== JSON.stringify(afterFp.metadata.headings);

  const summaryParts: string[] = [];
  if (changeReport.status !== "MEANINGFUL_CHANGE") {
    summaryParts.push(`No meaningful messaging or CTA change detected (${changeReport.status}).`);
  } else {
    if (headlineChanged) summaryParts.push("Headings changed.");
    if (addedCtas.length || removedCtas.length) {
      summaryParts.push(`CTA delta: +${addedCtas.length} added, -${removedCtas.length} removed.`);
    }
    if (themesAdded.length || themesRemoved.length) {
      summaryParts.push(`Messaging theme shift: +[${themesAdded.join(", ")}] -[${themesRemoved.join(", ")}].`);
    }
    if (summaryParts.length === 0) {
      summaryParts.push("Page body/metadata changed without altering tracked CTA or headline themes.");
    }
  }

  return {
    normalizedUrl: changeReport.normalizedUrl,
    changeStatus: changeReport.status,
    beforeObservedAt: changeReport.before.observedAt,
    afterObservedAt: changeReport.after.observedAt,
    beforeFingerprint: changeReport.before.meaningfulContentSha256,
    afterFingerprint: changeReport.after.meaningfulContentSha256,
    headlineChanged,
    beforeHeadlines: beforeFp.metadata.headings,
    afterHeadlines: afterFp.metadata.headings,
    addedCtas,
    removedCtas,
    unchangedCtas,
    ctaCategoriesAdded,
    ctaCategoriesRemoved,
    themesAdded,
    themesRemoved,
    summary: summaryParts.join(" "),
    limitations: [
      "CTA and messaging analysis reflects public HTML snapshots only; it cannot verify A/B experiment variants or conversion rate impact.",
    ],
  };
}
