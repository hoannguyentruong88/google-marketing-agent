import { describe, expect, it } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { AccountStore } from "../src/core/context.js";
import { registerAll } from "../src/server.js";
import { fakeServer } from "./fakes.js";
import {
  assertNoUnsupportedCompetitorKpiClaim, buildOpportunityMatrix, createFinding,
  findingsToCsv, normalizePublicHttpUrl, renderMarkdownReport, computeEvidenceRecordSha256, computeEvidenceSetSha256, verifyEvidenceRecordSha256, verifyEvidenceSetSha256, createSignedEvidenceManifest, verifySignedEvidenceManifest,
  type EvidenceFinding, type ResearchRun, verifySignedEvidenceManifestWithRegistry,
} from "../src/competitor-intelligence/index.js";

describe("competitor evidence boundaries", () => {
  it("rejects customer data labelled as competitor evidence", () => {
    expect(() => createFinding({ id:"x", category:"ads", claim:"auction row", sourcePlane:"CUSTOMER_GOOGLE_ACCOUNT", evidenceClass:"VERIFIED", sourceName:"Google Ads", scope:"competitor", confidence:"high" })).toThrow();
  });
  it("blocks unsupported financial KPIs on public competitor evidence", () => {
    const bad = [{ id:"x", category:"ads", claim:"Competitor ROAS is 8x", sourcePlane:"PUBLIC_COMPETITOR", evidenceClass:"PUBLIC_OBSERVATION", sourceName:"Public page", scope:"competitor", confidence:"low", limitations:[] }];
    expect(() => assertNoUnsupportedCompetitorKpiClaim(bad[0].claim)).toThrow();
  });
  it("requires third-party provider provenance for estimates", () => {
    expect(() => createFinding({ id:"x", category:"keyword", claim:"estimated volume", sourcePlane:"PUBLIC_COMPETITOR", evidenceClass:"THIRD_PARTY_ESTIMATE", sourceName:"provider", scope:"market", confidence:"low" })).toThrow();
  });
  it("rejects private source URLs in the exported finding helper", () => {
    expect(() => createFinding({ id:"x", category:"tracking", claim:"local endpoint", sourcePlane:"USER_SUPPLIED", evidenceClass:"UNKNOWN", sourceName:"user", sourceUrl:"http://127.0.0.1/admin", scope:"market", confidence:"low" })).toThrow();
  });
  it("does not assert hidden competitor performance metrics", () => {
    expect(() => assertNoUnsupportedCompetitorKpiClaim("Competitor ROAS is 8x")).toThrow();
    expect(() => assertNoUnsupportedCompetitorKpiClaim("GTM ID string found in HTML")).not.toThrow();
  });
});

describe("public URL guard", () => {
  it("normalizes public URL and removes fragment", () => {
    expect(normalizePublicHttpUrl("https://example.com/a#b").href).toBe("https://example.com/a");
  });
  it.each(["file:///etc/passwd","http://localhost/","http://127.0.0.1/","http://10.0.0.1/","http://192.168.1.1/","http://169.254.169.254/","http://user:pass@example.com/","http://example.com:8080/"])("rejects unsafe URL %s", url => {
    expect(() => normalizePublicHttpUrl(url)).toThrow();
  });
});

describe("opportunity matrix and reports", () => {
  const findings: EvidenceFinding[] = [
    { id:"p1", category:"landing-page", comparison:{ intent:"demo-intent", market:"US", device:"all", dateRange:{ start:"2026-12-01", end:"2026-12-20" }, measurement:"GSC impressions" }, claim:"Dedicated demo page observed", sourcePlane:"PUBLIC_COMPETITOR", evidenceClass:"PUBLIC_OBSERVATION", sourceName:"Page", sourceUrl:"https://competitor.example/demo", observedAt:"2026-12-20T00:00:00.000Z", scope:"competitor", confidence:"high", limitations:[] },
    { id:"c1", category:"landing-page", comparison:{ intent:"demo-intent", market:"us", device:"all", dateRange:{ start:"2026-12-01", end:"2026-12-20" }, measurement:"gsc impressions" }, claim:"Customer GSC impressions for related query", sourcePlane:"CUSTOMER_GOOGLE_ACCOUNT", evidenceClass:"VERIFIED", sourceName:"Search Console", observedAt:"2026-12-20T00:00:00.000Z", scope:"customer", confidence:"high", limitations:["API rows may be limited"] },
  ];
  it("creates opportunity only when both source scopes exist", () => {
    expect(buildOpportunityMatrix(findings)).toHaveLength(1);
    expect(buildOpportunityMatrix([findings[0]])).toHaveLength(0);
  });
  it("does not create an opportunity from category equality alone", () => {
    const categoryOnly = findings.map(({ comparison: _comparison, ...finding }) => finding);
    expect(buildOpportunityMatrix(categoryOnly)).toHaveLength(0);
  });
  it("does not compare findings with different explicit comparison keys", () => {
    const mismatched = [findings[0], { ...findings[1], comparison: { ...findings[1].comparison!, intent: "brand-awareness" } }];
    expect(buildOpportunityMatrix(mismatched)).toHaveLength(0);
  });
  it("normalizes comparison keys before matching", () => {
    const normalized = [findings[0], { ...findings[1], comparison: { ...findings[1].comparison!, intent: "  DEMO-INTENT  ", market: " US " } }];
    expect(buildOpportunityMatrix(normalized)).toHaveLength(1);
  });
  it("does not compare different date ranges", () => {
    const mismatched = [findings[0], { ...findings[1], comparison: { ...findings[1].comparison!, dateRange: { start: "2026-11-01", end: "2026-11-30" } } }];
    expect(buildOpportunityMatrix(mismatched)).toHaveLength(0);
  });
  it("does not compare different devices or measurement definitions", () => {
    const differentDevice = [findings[0], { ...findings[1], comparison: { ...findings[1].comparison!, device: "mobile" as const } }];
    const differentMeasurement = [findings[0], { ...findings[1], comparison: { ...findings[1].comparison!, measurement: "GA4 sessions" } }];
    expect(buildOpportunityMatrix(differentDevice)).toHaveLength(0);
    expect(buildOpportunityMatrix(differentMeasurement)).toHaveLength(0);
  });
  it("uses the weakest supporting confidence, not the strongest finding", () => {
    const mixed = [
      { ...findings[0], confidence: "high" as const },
      { ...findings[1], confidence: "low" as const },
      { id:"m1", category:"landing-page", claim:"Market note", sourcePlane:"USER_SUPPLIED" as const, evidenceClass:"UNKNOWN" as const, sourceName:"Note", observedAt:"2026-12-20T00:00:00.000Z", scope:"market" as const, confidence:"high" as const, limitations:[] },
    ];
    const [opportunity] = buildOpportunityMatrix(mixed);
    expect(opportunity.confidence).toBe("low");
    expect(opportunity.evidenceIds).toEqual(["c1", "p1"]);
  });
  it("uses medium when the weakest supporting evidence is medium", () => {
    const mixed = [{ ...findings[0], confidence:"high" as const }, { ...findings[1], confidence:"medium" as const }];
    expect(buildOpportunityMatrix(mixed)[0].confidence).toBe("medium");
  });
  it("exports provenance in Markdown and CSV", () => {
    const run: ResearchRun = { id:"run-1", createdAt:"2026-12-20T00:00:00.000Z", competitors:[{domain:"competitor.example"}], findings, warnings:["Coverage not guaranteed"], unavailableSources:[{source:"Crawler",reason:"Not implemented"}] };
    expect(renderMarkdownReport(run, buildOpportunityMatrix(findings))).toContain("PUBLIC\\_OBSERVATION");
    expect(findingsToCsv(findings)).toContain("CUSTOMER_GOOGLE_ACCOUNT");
  });
  it("neutralizes spreadsheet formula prefixes in untrusted CSV fields", () => {
    const malicious = [{ ...findings[0], claim: "=HYPERLINK(\"https://attacker.example\",\"click\")" }];
    const csv = findingsToCsv(malicious);
    expect(csv).toContain("'=HYPERLINK");
    expect(csv).not.toContain(',"=HYPERLINK');
  });
  it("escapes HTML tags in untrusted Markdown evidence claims", () => {
    const run: ResearchRun = {
      id: "run-html", createdAt: "2026-12-20T00:00:00.000Z", competitors: [],
      findings: [{ ...findings[0], claim: "<script>alert(1)</script>" }],
      warnings: [], unavailableSources: [],
    };
    const markdown = renderMarkdownReport(run);
    expect(markdown).toContain("\\<script\\>");
    expect(markdown).not.toContain("<script>");
  });
});

describe("MCP report input guardrails", () => {
  const server = fakeServer();
  registerAll(server as any, new AccountStore({ config: { accounts: {} }, credentials: { clientId: "i", clientSecret: "s", refreshToken: "r" } }));

  it("rejects private or local evidence source URLs in reports", async () => {
    await expect(server.tools.competitor_report.handler({
      competitors: [],
      findings: [{
        id: "local", category: "tracking", claim: "Local endpoint", sourcePlane: "USER_SUPPLIED",
        evidenceClass: "UNKNOWN", sourceName: "User", sourceUrl: "http://127.0.0.1/admin",
        scope: "market", confidence: "low", limitations: [],
      }],
      warnings: [], format: "markdown",
    })).resolves.toMatchObject({ content: [{ text: expect.stringContaining("IP literals") }] });
  });

  it("rejects cross-origin landing pages in reports", async () => {
    await expect(server.tools.competitor_report.handler({
      competitors: [{ domain: "competitor.example", landingPages: ["https://other.example/page"] }],
      findings: [], warnings: [], format: "markdown",
    })).resolves.toMatchObject({ content: [{ text: expect.stringContaining("declared origin") }] });
  });
  it("rejects duplicate evidence IDs in comparison input", async () => {
    const duplicate = [
      { id: "same", category: "ads", claim: "Public ad observed", sourcePlane: "PUBLIC_COMPETITOR", evidenceClass: "PUBLIC_OBSERVATION", sourceName: "Page", scope: "competitor", confidence: "high", limitations: [] },
      { id: "same", category: "ads", claim: "Customer ad data", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT", evidenceClass: "VERIFIED", sourceName: "Google Ads", scope: "customer", confidence: "high", limitations: [] },
    ];
    await expect(server.tools.competitor_compare.handler({ findings: duplicate })).resolves.toMatchObject({ content: [{ text: expect.stringContaining("Duplicate evidence finding id") }] });
  });
  it("rejects public competitor evidence incorrectly labelled with market scope", async () => {
    await expect(server.tools.competitor_compare.handler({ findings: [{
      id: "bad-scope", category: "ads", claim: "Public ad observed", sourcePlane: "PUBLIC_COMPETITOR",
      evidenceClass: "PUBLIC_OBSERVATION", sourceName: "Page", scope: "market", confidence: "high", limitations: [],
    }] })).resolves.toMatchObject({ content: [{ text: expect.stringContaining("must use competitor scope") }] });
  });
});


describe("V1.1 evidence policy hardening", () => {
  it("rejects unsupported KPI claims on public competitor evidence in MCP validation", async () => {
    const server = fakeServer();
    registerAll(server as any, new AccountStore({ config: { accounts: {} }, credentials: { clientId: "i", clientSecret: "s", refreshToken: "r" } }));
    await expect(server.tools.competitor_compare.handler({ findings: [{
      id: "public-roas", category: "ads", claim: "Estimated competitor ROAS is 5x",
      sourcePlane: "PUBLIC_COMPETITOR", evidenceClass: "PUBLIC_OBSERVATION", sourceName: "Public page",
      scope: "competitor", confidence: "low", limitations: [],
    }] })).resolves.toMatchObject({ content: [{ text: expect.stringContaining("cannot substantiate competitor financial or performance KPIs") }] });
  });

  it("allows a third-party KPI estimate only with provider provenance", async () => {
    const finding = createFinding({
      id: "provider-cpa", category: "ads", claim: "Estimated CPA is 42",
      sourcePlane: "THIRD_PARTY_PROVIDER", evidenceClass: "THIRD_PARTY_ESTIMATE",
      sourceName: "Provider estimate", scope: "market", confidence: "low",
    });
    expect(finding.evidenceClass).toBe("THIRD_PARTY_ESTIMATE");
  });

  it.each([
    "http://192.0.0.2/",
    "http://198.18.0.1/",
    "http://198.51.100.10/",
    "http://203.0.113.10/",
    "http://[::ffff:127.0.0.1]/",
  ])("rejects additional reserved or mapped IP URL %s", (url) => {
    expect(() => normalizePublicHttpUrl(url)).toThrow();
  });
});


describe("V1.3 evidence provenance validation", () => {
  const server = fakeServer();
  registerAll(server as any, new AccountStore({ config: { accounts: {} }, credentials: { clientId: "i", clientSecret: "s", refreshToken: "r" } }));
  const base = {
    id: "provenance-1", category: "measurement", claim: "Customer GSC clicks",
    comparison: { intent: "brand", market: "US", device: "all", dateRange: { start: "2026-12-01", end: "2026-12-20" }, measurement: "GSC clicks" },
    sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT", evidenceClass: "VERIFIED", sourceName: "Google Search Console",
    scope: "customer", confidence: "high", observedAt: "2026-12-20T08:00:00.000Z", limitations: ["Partial coverage: export is not guaranteed complete"],
  };
  const provenance = {
    sourceRecordId: "gsc-export-2026-12", sourceType: "gsc", collectedAt: "2026-12-20T08:00:00.000Z",
    coverageStatus: "partial", measurementDefinition: "GSC clicks",
  };
  it("accepts structured provenance with matching measurement definition", async () => {
    const result = await server.tools.competitor_compare.handler({ findings: [{ ...base, provenance }] });
    expect(result.content[0].text).toContain('"findings": 1');
  });
  it("rejects provenance whose measurement definition conflicts with comparison dimensions", async () => {
    const result = await server.tools.competitor_compare.handler({
      findings: [{ ...base, provenance: { ...provenance, measurementDefinition: "GA4 sessions" } }],
    });
    expect(result.content[0].text).toContain("measurementDefinition does not match comparison.measurement");
  });
  it("exports collection coverage and source record identifiers", () => {
    const finding = { ...base, observedAt: "2026-12-20T08:00:00.000Z", provenance, limitations: [] } as unknown as EvidenceFinding;
    const csv = findingsToCsv([finding]);
    expect(csv).toContain("gsc-export-2026-12");
    expect(csv).toContain("partial");
    const run: ResearchRun = { id: "p-run", createdAt: "2026-12-20T08:00:00.000Z", competitors: [], findings: [finding], warnings: [], unavailableSources: [] };
    expect(renderMarkdownReport(run)).toContain("Measurement definition: GSC clicks");
  });
});


describe("V1.4 source coverage and evidence integrity", () => {
  const server = fakeServer();
  registerAll(server as any, new AccountStore({ config: { accounts: {} }, credentials: { clientId: "i", clientSecret: "s", refreshToken: "r" } }));
  const base = {
    id: "integrity-1", category: "measurement", claim: "Customer GSC clicks",
    sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT", evidenceClass: "VERIFIED", sourceName: "Google Search Console",
    scope: "customer", confidence: "high", observedAt: "2026-12-20T08:00:00.000Z",
    limitations: ["Partial export; coverage not guaranteed"],
  };
  const provenance = {
    sourceRecordId: "gsc-export-2026-12", sourceType: "gsc", collectedAt: "2026-12-20T08:00:00.000Z",
    coverageStatus: "partial", measurementDefinition: "GSC clicks",
  };
  it("accepts provenance whose source type matches the source plane", async () => {
    const result = await server.tools.competitor_compare.handler({ findings: [{ ...base, provenance }] });
    expect(result.content[0].text).toContain('"findings": 1');
  });
  it("rejects a source type that conflicts with the declared source plane", async () => {
    const result = await server.tools.competitor_compare.handler({
      findings: [{ ...base, provenance: { ...provenance, sourceType: "public_page" } }],
    });
    expect(result.content[0].text).toContain("sourceType conflicts with sourcePlane");
  });
  it("rejects collection timestamps earlier than observation timestamps", async () => {
    const result = await server.tools.competitor_compare.handler({
      findings: [{ ...base, provenance: { ...provenance, collectedAt: "2026-12-19T08:00:00.000Z" } }],
    });
    expect(result.content[0].text).toContain("collectedAt cannot be earlier than observedAt");
  });
  it("requires a limitation note for partial or unknown source coverage", async () => {
    const result = await server.tools.competitor_compare.handler({
      findings: [{ ...base, limitations: [], provenance: { ...provenance, coverageStatus: "unknown" } }],
    });
    expect(result.content[0].text).toContain("must document limitations");
  });
  it("allows complete coverage without a limitation note but does not independently certify completeness", async () => {
    const result = await server.tools.competitor_compare.handler({
      findings: [{ ...base, limitations: [], provenance: { ...provenance, coverageStatus: "complete" } }],
    });
    expect(result.content[0].text).toContain('"findings": 1');
  });
  it("requires an explicit observation timestamp when provenance is supplied", async () => {
    const { observedAt: _observedAt, ...withoutObservedAt } = base;
    const result = await server.tools.competitor_compare.handler({
      findings: [{ ...withoutObservedAt, provenance }],
    });
    expect(result.content[0].text).toContain("observedAt is required when provenance is supplied");
  });
  it("continues to default observation time for findings without provenance", async () => {
    const { observedAt: _observedAt, ...withoutObservedAt } = base;
    const result = await server.tools.competitor_compare.handler({
      findings: [{ ...withoutObservedAt, provenance: undefined, limitations: [] }],
    });
    expect(result.content[0].text).toContain('"findings": 1');
  });
});


describe("V1.6 deterministic evidence record integrity", () => {
  const finding: EvidenceFinding = {
    id: "hash-1", category: "landing-page", claim: "Observed page",
    sourcePlane: "PUBLIC_COMPETITOR", evidenceClass: "PUBLIC_OBSERVATION",
    sourceName: "Public page", sourceUrl: "https://competitor.example/page",
    observedAt: "2026-12-20T00:00:00.000Z", scope: "competitor",
    confidence: "medium", limitations: ["Snapshot only"],
  };
  it("produces the same SHA-256 when object key insertion order differs", () => {
    const reordered = Object.fromEntries(Object.entries(finding).reverse()) as unknown as EvidenceFinding;
    expect(computeEvidenceRecordSha256(finding)).toBe(computeEvidenceRecordSha256(reordered));
  });
  it("changes the checksum when evidence content changes", () => {
    expect(computeEvidenceRecordSha256(finding)).not.toBe(
      computeEvidenceRecordSha256({ ...finding, claim: "Changed claim" }),
    );
  });
  it("exports the record checksum in Markdown and CSV", () => {
    const digest = computeEvidenceRecordSha256(finding);
    const run: ResearchRun = { id: "hash-run", createdAt: "2026-12-20T00:00:00.000Z", competitors: [], findings: [finding], warnings: [], unavailableSources: [] };
    expect(renderMarkdownReport(run)).toContain(digest);
    expect(findingsToCsv([finding])).toContain(digest);
  });
  it("canonicalizes undefined array slots like JSON null values", () => {
    const withUndefined = { ...finding, value: [undefined] };
    const withNull = { ...finding, value: [null] };
    expect(computeEvidenceRecordSha256(withUndefined)).toBe(computeEvidenceRecordSha256(withNull));
  });
  it("rejects non-JSON values instead of producing ambiguous checksums", () => {
    expect(() => computeEvidenceRecordSha256({ ...finding, value: 1n })).toThrow("JSON-compatible");
  });
  it("rejects circular evidence values", () => {
    const circular: { self?: unknown } = {};
    circular.self = circular;
    expect(() => computeEvidenceRecordSha256({ ...finding, value: circular })).toThrow("circular references");
  });

});


describe("V1.7 evidence set integrity", () => {
  const one: EvidenceFinding = {
    id: "set-1", category: "landing-page", claim: "Observed page",
    sourcePlane: "PUBLIC_COMPETITOR", evidenceClass: "PUBLIC_OBSERVATION",
    sourceName: "Public page", observedAt: "2026-12-20T00:00:00.000Z",
    scope: "competitor", confidence: "medium", limitations: [],
  };
  const two: EvidenceFinding = { ...one, id: "set-2", claim: "Second observation" };

  it("is deterministic for the same ordered evidence set", () => {
    expect(computeEvidenceSetSha256([one, two])).toBe(computeEvidenceSetSha256([one, two]));
  });
  it("changes when a record is omitted, added, reordered, or modified", () => {
    const original = computeEvidenceSetSha256([one, two]);
    expect(computeEvidenceSetSha256([one])).not.toBe(original);
    expect(computeEvidenceSetSha256([one, two, { ...one, id: "set-3" }])).not.toBe(original);
    expect(computeEvidenceSetSha256([two, one])).not.toBe(original);
    expect(computeEvidenceSetSha256([one, { ...two, claim: "Edited" }])).not.toBe(original);
  });
  it("includes the evidence set checksum in Markdown and CSV exports", () => {
    const digest = computeEvidenceSetSha256([one, two]);
    const run: ResearchRun = {
      id: "set-run", createdAt: "2026-12-20T00:00:00.000Z",
      competitors: [], findings: [one, two], warnings: [], unavailableSources: [],
    };
    expect(renderMarkdownReport(run)).toContain("Evidence set SHA-256: " + digest);
    expect(findingsToCsv([one, two])).toContain(digest);
    expect(findingsToCsv([one, two]).split("\\n")[0]).toContain("evidenceSetSha256");
  });
  it("defines a stable checksum for an empty evidence set", () => {
    expect(computeEvidenceSetSha256([])).toMatch(/^[a-f0-9]{64}$/);
  });
});


describe("V1.8 evidence checksum verification", () => {
  const one: EvidenceFinding = {
    id: "verify-1", category: "landing-page", claim: "Observed page",
    sourcePlane: "PUBLIC_COMPETITOR", evidenceClass: "PUBLIC_OBSERVATION",
    sourceName: "Public page", observedAt: "2026-12-20T00:00:00.000Z",
    scope: "competitor", confidence: "medium", limitations: [],
  };
  const two: EvidenceFinding = { ...one, id: "verify-2", claim: "Second observation" };

  it("returns MATCH for an unchanged evidence record and accepts uppercase hex", () => {
    const digest = computeEvidenceRecordSha256(one);
    expect(verifyEvidenceRecordSha256(one, digest.toUpperCase())).toMatchObject({ status: "MATCH", actualDigest: digest });
  });
  it("returns MISMATCH when the record differs from the trusted digest", () => {
    const digest = computeEvidenceRecordSha256(one);
    expect(verifyEvidenceRecordSha256({ ...one, claim: "Changed" }, digest)).toMatchObject({ status: "MISMATCH" });
  });
  it("returns INVALID_INPUT for malformed expected digests", () => {
    expect(verifyEvidenceRecordSha256(one, "not-a-digest")).toMatchObject({ status: "INVALID_INPUT" });
  });
  it("returns INVALID_INPUT for records that cannot be canonicalized", () => {
    expect(verifyEvidenceRecordSha256({ ...one, value: 1n }, "a".repeat(64))).toMatchObject({ status: "INVALID_INPUT" });
  });
  it("verifies the complete ordered evidence set", () => {
    const digest = computeEvidenceSetSha256([one, two]);
    expect(verifyEvidenceSetSha256([one, two], digest)).toMatchObject({ status: "MATCH", actualDigest: digest });
    expect(verifyEvidenceSetSha256([two, one], digest)).toMatchObject({ status: "MISMATCH" });
  });
  it("returns INVALID_INPUT for malformed evidence-set digests", () => {
    expect(verifyEvidenceSetSha256([one], "xyz")).toMatchObject({ status: "INVALID_INPUT" });
  });
});


describe("V1.9 Ed25519 signed evidence manifest", () => {
  const finding: EvidenceFinding = {
    id: "signed-1", category: "landing-page", claim: "Observed public page",
    sourcePlane: "PUBLIC_COMPETITOR", evidenceClass: "PUBLIC_OBSERVATION",
    sourceName: "Public page", observedAt: "2026-12-20T00:00:00.000Z",
    scope: "competitor", confidence: "medium", limitations: [],
  };
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();

  it("creates and verifies a signed manifest with the trusted public key", () => {
    const manifest = createSignedEvidenceManifest([finding], "test-key-1", privateKeyPem);
    expect(verifySignedEvidenceManifest([finding], manifest, "test-key-1", publicKeyPem)).toMatchObject({
      status: "VERIFIED", keyId: "test-key-1", evidenceCount: 1,
    });
  });
  it("rejects evidence modified after the manifest was signed", () => {
    const manifest = createSignedEvidenceManifest([finding], "test-key-1", privateKeyPem);
    expect(verifySignedEvidenceManifest([{ ...finding, claim: "Changed" }], manifest, "test-key-1", publicKeyPem))
      .toMatchObject({ status: "SIGNATURE_MISMATCH" });
  });
  it("rejects a manifest whose signature was modified", () => {
    const manifest = createSignedEvidenceManifest([finding], "test-key-1", privateKeyPem);
    const altered = { ...manifest, signature: Buffer.from("invalid").toString("base64") };
    expect(verifySignedEvidenceManifest([finding], altered, "test-key-1", publicKeyPem))
      .toMatchObject({ status: "SIGNATURE_MISMATCH" });
  });
  it("requires the caller's trusted key ID to match the manifest key ID", () => {
    const manifest = createSignedEvidenceManifest([finding], "test-key-1", privateKeyPem);
    expect(verifySignedEvidenceManifest([finding], manifest, "untrusted-key", publicKeyPem))
      .toMatchObject({ status: "INVALID_INPUT" });
  });
  it("rejects malformed manifests and invalid public keys safely", () => {
    const manifest = createSignedEvidenceManifest([finding], "test-key-1", privateKeyPem);
    expect(verifySignedEvidenceManifest([finding], { ...manifest, evidenceCount: -1 }, "test-key-1", publicKeyPem))
      .toMatchObject({ status: "INVALID_INPUT" });
    expect(verifySignedEvidenceManifest([finding], manifest, "test-key-1", "not a PEM key"))
      .toMatchObject({ status: "INVALID_INPUT" });
  });
  it("rejects an empty signing key ID", () => {
    expect(() => createSignedEvidenceManifest([finding], " ", privateKeyPem)).toThrow("keyId");
  });
});

describe("V1.10 trusted Ed25519 key registry", () => {
  const finding: EvidenceFinding = {
    id: "registry-1", category: "landing-page", claim: "Public page observed",
    sourcePlane: "PUBLIC_COMPETITOR", evidenceClass: "PUBLIC_OBSERVATION",
    sourceName: "Public page", observedAt: "2026-12-20T00:00:00.000Z",
    scope: "competitor", confidence: "medium", limitations: [],
  };
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const manifest = createSignedEvidenceManifest([finding], "registry-key-1", privateKeyPem);
  const key = {
    keyId: "registry-key-1", algorithm: "Ed25519" as const, publicKeyPem,
    status: "ACTIVE" as const, validFrom: "2026-01-01T00:00:00.000Z",
    validUntil: "2027-01-01T00:00:00.000Z",
  };

  it("verifies only after resolving the manifest key from the trusted registry", () => {
    expect(verifySignedEvidenceManifestWithRegistry([finding], manifest, [key], "2026-12-20T00:00:00.000Z"))
      .toMatchObject({ status: "VERIFIED", keyId: key.keyId });
  });
  it("rejects unknown and duplicate key IDs", () => {
    expect(verifySignedEvidenceManifestWithRegistry([finding], manifest, [], "2026-12-20T00:00:00.000Z"))
      .toMatchObject({ status: "KEY_NOT_FOUND" });
    expect(verifySignedEvidenceManifestWithRegistry([finding], manifest, [key, key], "2026-12-20T00:00:00.000Z"))
      .toMatchObject({ status: "DUPLICATE_KEY_ID" });
  });
  it("rejects revoked, not-yet-valid, and expired keys", () => {
    expect(verifySignedEvidenceManifestWithRegistry([finding], manifest, [{ ...key, status: "REVOKED", revokedAt: "2026-12-19T00:00:00.000Z" }], "2026-12-20T00:00:00.000Z"))
      .toMatchObject({ status: "KEY_REVOKED" });
    expect(verifySignedEvidenceManifestWithRegistry([finding], manifest, [key], "2025-12-20T00:00:00.000Z"))
      .toMatchObject({ status: "KEY_NOT_YET_VALID" });
    expect(verifySignedEvidenceManifestWithRegistry([finding], manifest, [key], "2027-01-01T00:00:00.000Z"))
      .toMatchObject({ status: "KEY_EXPIRED" });
  });
  it("rejects malformed validity metadata and non-Ed25519 public keys", () => {
    expect(verifySignedEvidenceManifestWithRegistry([finding], manifest, [{ ...key, validUntil: "invalid" }], "2026-12-20T00:00:00.000Z"))
      .toMatchObject({ status: "INVALID_INPUT" });
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const rsaPem = rsa.publicKey.export({ type: "spki", format: "pem" }).toString();
    expect(verifySignedEvidenceManifestWithRegistry([finding], manifest, [{ ...key, publicKeyPem: rsaPem }], "2026-12-20T00:00:00.000Z"))
      .toMatchObject({ status: "INVALID_INPUT" });
  });
  it("rejects invalid verification time", () => {
    expect(verifySignedEvidenceManifestWithRegistry([finding], manifest, [key], "not-a-time"))
      .toMatchObject({ status: "INVALID_INPUT" });
  });
});


describe("V1.27 duplicate-source evidence suppression", () => {
  const competitor: EvidenceFinding = {
    id: "public-source-1", category: "landing-page",
    comparison: { intent: "demo", market: "US", device: "all", dateRange: { start: "2026-12-01", end: "2026-12-20" }, measurement: "page presence" },
    claim: "Demo page observed", sourcePlane: "PUBLIC_COMPETITOR",
    evidenceClass: "PUBLIC_OBSERVATION", sourceName: "Competitor website",
    sourceUrl: "https://competitor.example/demo", observedAt: "2026-12-20T08:00:00.000Z",
    scope: "competitor", confidence: "low", limitations: ["Public page snapshot"],
  };
  const customer: EvidenceFinding = {
    id: "customer-source-1", category: "landing-page",
    comparison: { intent: "demo", market: "US", device: "all", dateRange: { start: "2026-12-01", end: "2026-12-20" }, measurement: "page presence" },
    claim: "Customer page presence", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
    evidenceClass: "VERIFIED", sourceName: "Customer GSC", observedAt: "2026-12-20T08:00:00.000Z",
    scope: "customer", confidence: "medium", limitations: [],
  };
  it("does not count repeated records from the same public URL twice", () => {
    const repeated = { ...competitor, id: "public-source-duplicate", claim: "Same page re-recorded" };
    const [opportunity] = buildOpportunityMatrix([competitor, repeated, customer]);
    expect(opportunity.evidenceIds).toEqual(["customer-source-1", "public-source-1"]);
  });
  it("uses provenance source record identity to suppress repeated exports", () => {
    const withProvenance = { ...customer, provenance: {
      sourceRecordId: "export-2026-12", sourceType: "gsc" as const,
      collectedAt: "2026-12-20T08:00:00.000Z", coverageStatus: "complete" as const,
      measurementDefinition: "page presence",
    } };
    const repeated = { ...withProvenance, id: "customer-source-duplicate", claim: "Same export repeated" };
    const [opportunity] = buildOpportunityMatrix([competitor, withProvenance, repeated]);
    expect(opportunity.evidenceIds).toEqual(["customer-source-1", "public-source-1"]);
  });
});


describe("V1.28 canonical source URL identity", () => {
  const competitor: EvidenceFinding = {
    id: "canonical-source-1", category: "landing-page",
    comparison: { intent: "demo", market: "US", device: "all", dateRange: { start: "2026-12-01", end: "2026-12-20" }, measurement: "page presence" },
    claim: "Demo page observed", sourcePlane: "PUBLIC_COMPETITOR",
    evidenceClass: "PUBLIC_OBSERVATION", sourceName: "Competitor website",
    sourceUrl: "https://COMPETITOR.example:443/demo#first", observedAt: "2026-12-20T08:00:00.000Z",
    scope: "competitor", confidence: "low", limitations: ["Public page snapshot"],
  };
  const customer: EvidenceFinding = {
    id: "canonical-customer-1", category: "landing-page",
    comparison: { ...competitor.comparison! },
    claim: "Customer page presence", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
    evidenceClass: "VERIFIED", sourceName: "Customer GSC", observedAt: "2026-12-20T08:00:00.000Z",
    scope: "customer", confidence: "medium", limitations: [],
  };

  it("suppresses URL variants that differ only by host casing, default port, or fragment", () => {
    const repeated = {
      ...competitor, id: "canonical-source-duplicate",
      sourceUrl: "https://competitor.example/demo#second",
      claim: "Same canonical page re-recorded",
    };
    const [opportunity] = buildOpportunityMatrix([competitor, repeated, customer]);
    expect(opportunity.evidenceIds).toEqual(["canonical-customer-1", "canonical-source-1"]);
  });

  it("does not collapse distinct paths or query strings into one source", () => {
    const distinct = {
      ...competitor, id: "canonical-source-distinct",
      sourceUrl: "https://competitor.example/demo?variant=2",
    };
    const [opportunity] = buildOpportunityMatrix([competitor, distinct, customer]);
    expect(opportunity.evidenceIds).toEqual([
      "canonical-customer-1", "canonical-source-1", "canonical-source-distinct",
    ]);
  });
});


describe("V1.29 conservative confidence across duplicate sources", () => {
  const publicFinding: EvidenceFinding = {
    id: "confidence-public-high", category: "landing-page",
    comparison: { intent: "demo", market: "US", device: "all", dateRange: { start: "2026-12-01", end: "2026-12-20" }, measurement: "page presence" },
    claim: "Demo page observed", sourcePlane: "PUBLIC_COMPETITOR",
    evidenceClass: "PUBLIC_OBSERVATION", sourceName: "Competitor website",
    sourceUrl: "https://competitor.example/demo", observedAt: "2026-12-20T08:00:00.000Z",
    scope: "competitor", confidence: "high", limitations: ["Snapshot"],
  };
  const customerFinding: EvidenceFinding = {
    id: "confidence-customer", category: "landing-page",
    comparison: { ...publicFinding.comparison! },
    claim: "Customer page presence", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
    evidenceClass: "VERIFIED", sourceName: "Customer GSC", observedAt: "2026-12-20T08:00:00.000Z",
    scope: "customer", confidence: "high", limitations: [],
  };

  it("uses the weakest confidence among duplicate source records regardless of input order", () => {
    const lowerConfidenceDuplicate = {
      ...publicFinding, id: "confidence-public-low", confidence: "low" as const,
      claim: "Same page with lower confidence",
    };
    const forward = buildOpportunityMatrix([publicFinding, lowerConfidenceDuplicate, customerFinding])[0];
    const reverse = buildOpportunityMatrix([lowerConfidenceDuplicate, publicFinding, customerFinding])[0];

    expect(forward.confidence).toBe("low");
    expect(reverse.confidence).toBe("low");
    expect(forward.evidenceIds).toContain("confidence-public-low");
    expect(reverse.evidenceIds).toContain("confidence-public-low");
    expect(forward.evidenceIds).toHaveLength(2);
    expect(reverse.evidenceIds).toHaveLength(2);
  });
});


describe("V1.30 deterministic duplicate representative selection", () => {
  const publicFinding: EvidenceFinding = {
    id: "deterministic-b", category: "landing-page",
    comparison: { intent: "demo", market: "US", device: "all", dateRange: { start: "2026-12-01", end: "2026-12-20" }, measurement: "page presence" },
    claim: "Demo page observed", sourcePlane: "PUBLIC_COMPETITOR",
    evidenceClass: "PUBLIC_OBSERVATION", sourceName: "Competitor website",
    sourceUrl: "https://competitor.example/demo", observedAt: "2026-12-20T08:00:00.000Z",
    scope: "competitor", confidence: "medium", limitations: ["Snapshot"],
  };
  const customerFinding: EvidenceFinding = {
    id: "deterministic-customer", category: "landing-page",
    comparison: { ...publicFinding.comparison! },
    claim: "Customer page presence", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
    evidenceClass: "VERIFIED", sourceName: "Customer GSC", observedAt: "2026-12-20T08:00:00.000Z",
    scope: "customer", confidence: "medium", limitations: [],
  };

  it("selects the same evidence ID for equal-confidence duplicates in any input order", () => {
    const other = { ...publicFinding, id: "deterministic-a", claim: "Same page observed again" };
    const forward = buildOpportunityMatrix([publicFinding, other, customerFinding])[0];
    const reverse = buildOpportunityMatrix([other, publicFinding, customerFinding])[0];

    expect(forward.evidenceIds).toEqual(["deterministic-a", "deterministic-customer"]);
    expect(reverse.evidenceIds).toEqual(forward.evidenceIds);
  });
});


describe("V1.31 comparison date-range validation", () => {
  const publicFinding: EvidenceFinding = {
    id: "date-valid-public", category: "landing-page",
    comparison: { intent: "demo", market: "US", device: "all", dateRange: { start: "2026-12-01", end: "2026-12-20" }, measurement: "page presence" },
    claim: "Public demo page", sourcePlane: "PUBLIC_COMPETITOR",
    evidenceClass: "PUBLIC_OBSERVATION", sourceName: "Competitor page",
    sourceUrl: "https://competitor.example/demo", observedAt: "2026-12-20T08:00:00.000Z",
    scope: "competitor", confidence: "low", limitations: [],
  };
  const customerFinding: EvidenceFinding = {
    id: "date-valid-customer", category: "landing-page",
    comparison: { ...publicFinding.comparison! },
    claim: "Customer page presence", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
    evidenceClass: "VERIFIED", sourceName: "Customer GSC",
    observedAt: "2026-12-20T08:00:00.000Z", scope: "customer",
    confidence: "medium", limitations: [],
  };

  it("keeps valid leap-day date ranges comparable", () => {
    const leapPublic = {
      ...publicFinding,
      comparison: { ...publicFinding.comparison!, dateRange: { start: "2024-02-29", end: "2024-03-01" } },
    };
    const leapCustomer = {
      ...customerFinding,
      comparison: { ...customerFinding.comparison!, dateRange: { start: "2024-02-29", end: "2024-03-01" } },
    };
    expect(buildOpportunityMatrix([leapPublic, leapCustomer])).toHaveLength(1);
  });

  it.each([
    ["impossible month", "2026-13-01", "2026-12-20"],
    ["impossible day", "2026-02-30", "2026-12-20"],
    ["non-padded date", "2026-2-01", "2026-12-20"],
    ["timestamp instead of date-only", "2026-12-01T00:00:00Z", "2026-12-20"],
    ["reversed range", "2026-12-21", "2026-12-20"],
  ])("does not compare an invalid %s range", (_label, start, end) => {
    const invalid = {
      ...publicFinding,
      comparison: { ...publicFinding.comparison!, dateRange: { start, end } },
    };
    expect(buildOpportunityMatrix([invalid, customerFinding])).toHaveLength(0);
  });
});


describe("V1.32 deterministic opportunity ordering", () => {
  const base: EvidenceFinding = {
    id: "order-public-a", category: "landing-page",
    comparison: { intent: "demo", market: "US", device: "all", dateRange: { start: "2026-12-01", end: "2026-12-20" }, measurement: "page presence" },
    claim: "Public demo page", sourcePlane: "PUBLIC_COMPETITOR",
    evidenceClass: "PUBLIC_OBSERVATION", sourceName: "Competitor page",
    sourceUrl: "https://competitor.example/demo", observedAt: "2026-12-20T08:00:00.000Z",
    scope: "competitor", confidence: "low", limitations: [],
  };
  const customer: EvidenceFinding = {
    ...base, id: "order-customer-a", claim: "Customer demo page",
    sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT", evidenceClass: "VERIFIED",
    sourceName: "Customer GSC", sourceUrl: undefined, scope: "customer",
    confidence: "medium",
  };
  const secondCompetitor = {
    ...base, id: "order-public-b", category: "tracking",
    comparison: { ...base.comparison!, intent: "purchase" },
    sourceUrl: "https://competitor.example/checkout",
  };
  const secondCustomer = {
    ...customer, id: "order-customer-b", category: "tracking",
    comparison: { ...customer.comparison!, intent: "purchase" },
  };

  it("returns the same opportunity and evidence ordering for reversed inputs", () => {
    const forward = buildOpportunityMatrix([base, customer, secondCompetitor, secondCustomer]);
    const reverse = buildOpportunityMatrix([secondCustomer, secondCompetitor, customer, base]);
    expect(reverse).toEqual(forward);
    expect(forward.map((item) => item.title)).toEqual([...forward.map((item) => item.title)].sort());
    expect(forward[0].evidenceIds).toEqual(["order-customer-a", "order-public-a"]);
  });
});


describe("V1.33 opportunity title collision ordering", () => {
  const makePair = (prefix: string, start: string, end: string): EvidenceFinding[] => {
    const comparison = {
      intent: "demo", market: "US", device: "all" as const,
      dateRange: { start, end }, measurement: "page presence",
    };
    return [
      {
        id: prefix + "-public", category: "landing-page", comparison,
        claim: "Public demo page", sourcePlane: "PUBLIC_COMPETITOR",
        evidenceClass: "PUBLIC_OBSERVATION", sourceName: "Competitor page",
        sourceUrl: "https://competitor.example/" + prefix,
        observedAt: "2026-12-20T08:00:00.000Z", scope: "competitor",
        confidence: "low", limitations: [],
      },
      {
        id: prefix + "-customer", category: "landing-page", comparison,
        claim: "Customer demo page", sourcePlane: "CUSTOMER_GOOGLE_ACCOUNT",
        evidenceClass: "VERIFIED", sourceName: "Customer GSC",
        observedAt: "2026-12-20T08:00:00.000Z", scope: "customer",
        confidence: "medium", limitations: [],
      },
    ] as EvidenceFinding[];
  };

  it("stabilizes ordering when distinct comparison groups share the same title", () => {
    const earlier = makePair("range-a", "2026-11-01", "2026-11-30");
    const later = makePair("range-b", "2026-12-01", "2026-12-20");
    const forward = buildOpportunityMatrix([...later, ...earlier]);
    const reverse = buildOpportunityMatrix([...earlier].reverse().concat([...later].reverse()));
    expect(forward).toEqual(reverse);
    expect(forward.map((item) => item.evidenceIds)).toEqual([
      ["range-a-customer", "range-a-public"],
      ["range-b-customer", "range-b-public"],
    ]);
  });
});
