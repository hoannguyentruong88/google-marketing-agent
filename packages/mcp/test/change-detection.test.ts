import { describe, expect, it } from "vitest";
import {
  detectCompetitorPageChanges,
  fingerprintPublicPageSnapshot,
} from "../src/competitor-intelligence/index.js";

const baseHtml = `<!doctype html>
<html>
  <head>
    <title>Acme CRM - Book a Demo</title>
    <meta name="description" content="Fast CRM for B2B teams">
    <link rel="canonical" href="https://competitor.example/demo?utm_source=ads">
    <script nonce="abc123">window.analytics = 1;</script>
  </head>
  <body>
    <!-- build 101 -->
    <h1>Close deals faster</h1>
    <p>Trusted by 5,000 teams.</p>
    <a href="/signup?gclid=111">Start free trial</a>
  </body>
</html>`;

describe("V1.39 competitor change detection", () => {
  it("produces deterministic content fingerprints and ignores HTML/tracking noise", () => {
    const noisyHtml = `<!doctype html>
<html>
  <head>
    <title>  Acme CRM -   Book a Demo </title>
    <meta content="Fast CRM for B2B teams" name="description">
    <link href="https://COMPETITOR.example/demo?fbclid=999&_t=12345" rel="canonical">
    <script nonce="zzz999">window.analytics = 2; console.log("changed");</script>
    <style>.hero { color: blue; }</style>
  </head>
  <body>
    <!-- build 202 -->
    <h1>Close   deals faster</h1>
    <p>Trusted by 5,000 teams.</p>
    <a href="/signup?utm_campaign=winter">Start free trial</a>
  </body>
</html>`;

    const report = detectCompetitorPageChanges(
      { snapshotId: "s1", url: "https://competitor.example/demo#top", observedAt: "2026-12-19T08:00:00Z", html: baseHtml },
      { snapshotId: "s2", url: "https://competitor.example/demo?utm_source=email", observedAt: "2026-12-20T08:00:00Z", html: noisyHtml },
    );

    expect(report.status).toBe("NOISE_ONLY");
    expect(report.changes).toEqual([]);
    expect(report.before.meaningfulContentSha256).toBe(report.after.meaningfulContentSha256);
    expect(report.before.rawContentSha256).not.toBe(report.after.rawContentSha256);
    expect(report.before.observedAt).toBe("2026-12-19T08:00:00.000Z");
    expect(report.after.observedAt).toBe("2026-12-20T08:00:00.000Z");
  });

  it("detects meaningful title, heading, CTA, and copy changes while preserving before/after evidence", () => {
    const updatedHtml = baseHtml
      .replace("Acme CRM - Book a Demo", "Acme CRM - Enterprise Pricing")
      .replace("Close deals faster", "Scale enterprise revenue")
      .replace("Start free trial", "Request custom quote");

    const report = detectCompetitorPageChanges(
      { snapshotId: "s1", url: "https://competitor.example/demo", observedAt: "2026-12-19T08:00:00Z", html: baseHtml },
      { snapshotId: "s2", url: "https://competitor.example/demo", observedAt: "2026-12-20T08:00:00Z", html: updatedHtml },
    );

    expect(report.status).toBe("MEANINGFUL_CHANGE");
    expect(report.changes.map(c => c.field)).toEqual(
      expect.arrayContaining(["title", "headings", "ctaTexts", "visibleText"]),
    );
    expect(report.before.snapshotId).toBe("s1");
    expect(report.after.snapshotId).toBe("s2");
  });

  it("reports UNCHANGED when raw HTML is byte-identical", () => {
    const report = detectCompetitorPageChanges(
      { snapshotId: "s1", url: "https://competitor.example/demo", observedAt: "2026-12-19T08:00:00Z", html: baseHtml },
      { snapshotId: "s2", url: "https://competitor.example/demo", observedAt: "2026-12-20T08:00:00Z", html: baseHtml },
    );
    expect(report.status).toBe("UNCHANGED");
    expect(report.changes).toEqual([]);
  });

  it("rejects cross-URL comparisons, reversed timestamps, and unsafe private URLs", () => {
    expect(() => detectCompetitorPageChanges(
      { snapshotId: "s1", url: "https://competitor.example/a", observedAt: "2026-12-19T08:00:00Z", html: baseHtml },
      { snapshotId: "s2", url: "https://competitor.example/b", observedAt: "2026-12-20T08:00:00Z", html: baseHtml },
    )).toThrow("different URLs");

    expect(() => detectCompetitorPageChanges(
      { snapshotId: "s1", url: "https://competitor.example/a", observedAt: "2026-12-20T08:00:00Z", html: baseHtml },
      { snapshotId: "s2", url: "https://competitor.example/a", observedAt: "2026-12-19T08:00:00Z", html: baseHtml },
    )).toThrow("cannot precede");

    expect(() => fingerprintPublicPageSnapshot({
      snapshotId: "s-local",
      url: "http://127.0.0.1/admin",
      observedAt: "2026-12-20T08:00:00Z",
      html: baseHtml,
    })).toThrow();
  });
});
