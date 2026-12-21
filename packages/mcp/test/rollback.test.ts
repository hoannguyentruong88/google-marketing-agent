import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AccountStore } from "../src/core/context.js";
import { defineTool } from "../src/core/tool.js";
import { appendChange, listChanges } from "../src/core/changelog.js";
import { containsUnresolvedSecretRef, rollbackOps, SECRET_REF_MAX_TRAVERSAL_DEPTH } from "../src/core/snapshot.js";
import { registerRollback } from "../src/ads/write/rollback.js";
import { registerChangesList } from "../src/accounts/changes.js";
import { fakeCustomer, fakeServer } from "./fakes.js";

let customer: ReturnType<typeof fakeCustomer>;
let server: ReturnType<typeof fakeServer>;
const run = async (name: string, args: Record<string, unknown>) => (await server.tools[name].handler(args)).content[0].text as string;

let second: ReturnType<typeof fakeCustomer>;
const prof = (customerId: string, writes = true) => ({ customerId, currency: "USD", timezone: "UTC", writes });

function setup(accounts: Record<string, ReturnType<typeof prof>>, def?: string) {
  process.env.GOOGLE_MARKETING_AGENT_CONFIG = join(mkdtempSync(join(tmpdir(), "gma-")), "accounts.json");
  customer = fakeCustomer();
  second = fakeCustomer();
  const store = new AccountStore({
    config: { default: def, accounts },
    credentials: { clientId: "id", clientSecret: "s", refreshToken: "r" },
    makeCustomer: (p) => (p.customerId === "2" ? second : customer),
  });
  server = fakeServer();
  const tool = defineTool(server as any, store);
  registerRollback(tool);
  registerChangesList(tool);
}

beforeEach(() => setup({ acme: prof("1") }));

const budgetChange = () =>
  appendChange("acme", {
    product: "ads", tool: "ads_update_budget", summary: "budget 40 to 60",
    before: [{ entity: "campaign_budget", resource_name: "customers/1/campaignBudgets/9", values: { amount_micros: 40_000_000 } }],
  });

describe("ads_rollback", () => {
  it("previews without mutating, then applies and logs the rollback", async () => {
    const e = budgetChange();
    expect(await run("ads_rollback", { changeId: e.id })).toMatch(/^DRY RUN OK/);
    expect(customer.calls).toHaveLength(1);
    expect(customer.calls[0].options?.validate_only).toBe(true);
    expect((customer.calls[0].ops as any[])[0].resource.amount_micros).toBe(40_000_000);
    expect(await run("ads_rollback", { changeId: e.id, confirm: true })).toMatch(/APPLIED/);
    expect(await run("changes_list", {})).toMatch(new RegExp(`Rollback of ${e.id}`));
  });

  it("explains an unknown id", async () => {
    expect(await run("ads_rollback", { changeId: "nope" })).toMatch(/No change "nope" for account acme/);
    expect(customer.calls).toHaveLength(0);
  });

  it("refuses non-Ads and snapshot-failed entries with a reason and no Google calls", async () => {
    const g = appendChange("acme", { product: "gtm", tool: "gtm_publish", summary: "publish v12" });
    const f = appendChange("acme", { product: "ads", tool: "ads_update_budget", summary: "x", snapshotError: "boom" });
    for (const id of [g.id, f.id]) {
      for (const confirm of [false, true]) expect(await run("ads_rollback", { changeId: id, confirm })).toMatch(/^REFUSED/);
    }
    expect(await run("ads_rollback", { changeId: g.id })).toMatch(/gtm_publish/);
    expect(await run("ads_rollback", { changeId: f.id })).toMatch(/boom/);
    expect(customer.calls).toHaveLength(0);
    expect(customer.queries).toHaveLength(0);
  });

  it("lists everything it can't revert", async () => {
    const e = appendChange("acme", {
      product: "ads", tool: "ads_demand_gen_audience", summary: "mixed",
      before: [{ entity: "campaign", resource_name: "customers/1/campaigns/5", values: { name: null } }],
      notSnapshotted: ["customers/1/campaigns/6"],
      ops: [{ entity: "campaign", operation: "remove", resource: "customers/1/campaigns/7" }],
      created: [
        { entity: "asset", resource_name: "customers/1/assets/1" },
        { entity: "campaign_budget", resource_name: "customers/1/campaignBudgets/2" },
      ],
    });
    const out = await run("ads_rollback", { changeId: e.id });
    expect(out).toMatch(/^DRY RUN OK/);
    for (const s of ["campaigns/5 name (no prior value recorded) not reverted", "campaigns/6 not snapshotted", "campaigns/7 removal not reverted", "assets/1 (asset is not removed"])
      expect(out).toContain(s);
    expect(customer.calls[0].ops).toHaveLength(1); // only the budget removal
  });

  it("won't roll back twice, or roll back a rollback", async () => {
    const e = budgetChange();
    await run("ads_rollback", { changeId: e.id, confirm: true });
    const n = customer.calls.length;
    const rb = (await run("changes_list", {})).match(/- (\w+) · .* Rollback of/)![1];
    expect(await run("ads_rollback", { changeId: e.id, confirm: true })).toBe(`Already rolled back by ${rb} — nothing changed`);
    expect(await run("ads_rollback", { changeId: rb, confirm: true })).toMatch(/is itself a rollback; re-run the original change instead/);
    expect(customer.calls).toHaveLength(n);
  });

  it("refuses on a read-only profile with zero calls", async () => {
    setup({ acme: prof("1", false) });
    const e = budgetChange();
    expect(await run("ads_rollback", { changeId: e.id, confirm: true })).toMatch(/^REFUSED: profile "acme" is read-only/);
    expect(customer.calls).toHaveLength(0);
  });

  it("scopes changes to the account", async () => {
    setup({ acme: prof("1"), beta: prof("2") }, "acme");
    const e = appendChange("beta", {
      product: "ads", tool: "ads_update_budget", summary: "b",
      before: [{ entity: "campaign_budget", resource_name: "customers/2/campaignBudgets/9", values: { amount_micros: 1 } }],
    });
    expect(await run("ads_rollback", { changeId: e.id })).toMatch(/No change .* for account acme/);
    expect(customer.calls).toHaveLength(0);
    expect(await run("ads_rollback", { changeId: e.id, account: "beta" })).toMatch(/^DRY RUN OK/);
    expect(second.calls).toHaveLength(1);
    expect(customer.calls).toHaveLength(0);
  });

  it("keeps multi-line summaries on one changes_list line", async () => {
    appendChange("acme", { product: "ads", tool: "t", summary: "a\nb" });
    expect(await run("changes_list", {})).toMatch(/a · b$/);
  });

  describe("AUD-02 — Rollback Partial Completion Integrity", () => {
    it("marks all-reversible rollback as ROLLED_BACK with rollbackOf and enforces idempotency on retry", async () => {
      const e = budgetChange();
      const applied = await run("ads_rollback", { changeId: e.id, confirm: true });
      expect(applied).toMatch(/^APPLIED/);
      expect(applied).toContain("[Status: ROLLED_BACK]");

      const entries = listChanges("acme", 10);
      const rbEntry = entries.find((c) => c.rollbackOf === e.id);
      expect(rbEntry).toBeDefined();
      expect(rbEntry?.rollbackStatus).toBe("ROLLED_BACK");

      const retry = await run("ads_rollback", { changeId: e.id, confirm: true });
      expect(retry).toBe(`Already rolled back by ${rbEntry!.id} — nothing changed`);
    });

    it("single redacted field: restores non-sensitive fields, records PARTIAL_ROLLBACK without rollbackOf, and retry never claims Already rolled back", async () => {
      const e = appendChange("acme", {
        product: "ads",
        tool: "ads_update_campaign",
        summary: "update campaign with token in name",
        before: [
          {
            entity: "campaign",
            resource_name: "customers/1/campaigns/5",
            values: {
              name: "Old Name [REDACTED:GOOGLE_ACCESS_TOKEN]",
              status: "ENABLED",
            },
          },
        ],
      });

      const applied = await run("ads_rollback", { changeId: e.id, confirm: true });
      expect(applied).toMatch(/^APPLIED/);
      expect(applied).toContain("[Status: PARTIAL_ROLLBACK]");
      expect(applied).toContain("customers/1/campaigns/5 name (redacted in changelog; cannot revert automatically) not reverted");

      // Only the non-sensitive field was sent; no redaction marker sent to Google Ads
      expect(customer.calls).toHaveLength(1);
      expect(customer.calls[0].ops).toEqual([
        {
          entity: "campaign",
          operation: "update",
          resource: { resource_name: "customers/1/campaigns/5", status: "ENABLED" },
        },
      ]);
      expect(JSON.stringify(customer.calls[0].ops)).not.toContain("[REDACTED:");

      // Changelog must NOT have `rollbackOf` as a completed rollback marker
      const entries = listChanges("acme", 10);
      expect(entries.find((c) => c.rollbackOf === e.id)).toBeUndefined();
      const partialEntry = entries.find((c) => c.partialRollbackOf === e.id);
      expect(partialEntry).toBeDefined();
      expect(partialEntry?.rollbackStatus).toBe("PARTIAL_ROLLBACK");

      // Subsequent retry must NOT claim "Already rolled back" and must NOT send duplicate mutations
      const retry = await run("ads_rollback", { changeId: e.id, confirm: true });
      expect(retry).not.toContain("Already rolled back");
      expect(retry).toContain("Status: PARTIAL_ROLLBACK (incomplete)");
      expect(retry).toContain(partialEntry!.id);
      expect(retry).toContain("customers/1/campaigns/5 name");
      expect(customer.calls).toHaveLength(1);

      // Rolling back the partial rollback entry itself is also refused
      expect(await run("ads_rollback", { changeId: partialEntry!.id, confirm: true })).toMatch(
        /is itself a rollback; re-run the original change instead/,
      );
    });

    it("multiple redacted fields and unresolved SecretRef envelopes are all skipped without sending markers or refs", async () => {
      const e = appendChange("acme", {
        product: "ads",
        tool: "ads_update_campaign",
        summary: "multiple redacted fields",
        before: [
          {
            entity: "campaign",
            resource_name: "customers/1/campaigns/5",
            values: {
              name: "[REDACTED:KEY:secret]",
              tracking_url_template: "https://track.example/?key=[REDACTED:URL_PARAM]",
              custom_secret: { __secretRef: true, ref: "sm://projects/p/secrets/s/versions/1", kind: "ads_webhook" },
              nested_refs: [{ __secretRef: true, ref: "sm://projects/p/secrets/s/versions/2", kind: "ads_nested" }],
              status: "PAUSED",
            },
          },
        ],
      });

      const applied = await run("ads_rollback", { changeId: e.id, confirm: true });
      expect(applied).toMatch(/^APPLIED/);
      expect(applied).toContain("[Status: PARTIAL_ROLLBACK]");
      expect(customer.calls).toHaveLength(1);
      expect(customer.calls[0].ops).toEqual([
        {
          entity: "campaign",
          operation: "update",
          resource: { resource_name: "customers/1/campaigns/5", status: "PAUSED" },
        },
      ]);
      const sent = JSON.stringify(customer.calls[0].ops);
      expect(sent).not.toContain("[REDACTED:");
      expect(sent).not.toContain("__secretRef");
    });

    it("all fields redacted returns SKIPPED_REDACTED_FIELDS with zero empty update ops and zero changelog completion marker", async () => {
      const e = appendChange("acme", {
        product: "ads",
        tool: "ads_update_campaign",
        summary: "all redacted",
        before: [
          {
            entity: "campaign",
            resource_name: "customers/1/campaigns/5",
            values: {
              name: "[REDACTED:GOOGLE_ACCESS_TOKEN]",
              tracking_url_template: { __secretRef: true, ref: "sm://projects/p/secrets/s/versions/1", kind: "ads_secret" },
            },
          },
        ],
      });

      for (const confirm of [false, true]) {
        const out = await run("ads_rollback", { changeId: e.id, confirm });
        expect(out).toMatch(/^Status: SKIPPED_REDACTED_FIELDS \(nothing changed\)/);
        expect(out).toContain("no empty update operation was sent");
        expect(out).toContain("customers/1/campaigns/5 name");
        expect(out).toContain("customers/1/campaigns/5 tracking_url_template");
      }
      expect(customer.calls).toHaveLength(0);
      expect(customer.queries).toHaveLength(0);
      expect(listChanges("acme", 10).find((c) => c.rollbackOf === e.id || c.partialRollbackOf === e.id)).toBeUndefined();
    });

    it("distinguishes API failure (ROLLBACK_FAILED) from skipped fields and keeps retry possible", async () => {
      const e = appendChange("acme", {
        product: "ads",
        tool: "ads_update_campaign",
        summary: "partial rollback api fail",
        before: [
          {
            entity: "campaign",
            resource_name: "customers/1/campaigns/5",
            values: {
              name: "[REDACTED:GOOGLE_ACCESS_TOKEN]",
              status: "ENABLED",
            },
          },
        ],
      });

      let shouldFail = true;
      const origMutate = customer.mutateResources;
      customer.mutateResources = async (ops: any, opts?: any) => {
        if (shouldFail) throw new Error("Google Ads quota exceeded");
        return origMutate(ops, opts);
      };

      const failed = await run("ads_rollback", { changeId: e.id, confirm: true });
      expect(failed).toMatch(/^Status: ROLLBACK_FAILED\nFAILED/);
      expect(failed).toContain("Google Ads quota exceeded");
      // Failure must NOT mark the rollback as applied or partially applied
      expect(listChanges("acme", 10).find((c) => c.rollbackOf === e.id || c.partialRollbackOf === e.id)).toBeUndefined();

      // Retry succeeds once API recovers
      shouldFail = false;
      const recovered = await run("ads_rollback", { changeId: e.id, confirm: true });
      expect(recovered).toMatch(/^APPLIED/);
      expect(recovered).toContain("[Status: PARTIAL_ROLLBACK]");
    });

    it("refuses GTM changes cleanly without sending any redacted values to external APIs", async () => {
      const gtmEntry = appendChange("acme", {
        product: "gtm",
        tool: "gtm_upsert",
        summary: "gtm tag with redacted secret",
        result: { parameter: [{ key: "api_secret", value: "[REDACTED:KEY:apisecret]" }] },
      });
      const out = await run("ads_rollback", { changeId: gtmEntry.id, confirm: true });
      expect(out).toMatch(/^REFUSED \(nothing changed\): .*gtm_publish/);
      expect(customer.calls).toHaveLength(0);
    });

    it("AUDIT-02: fails closed on SecretRef depth boundary and depth overflow (objects, arrays, benign deep trees) without FULL_ROLLBACK or empty update ops", async () => {
      const wrapObj = (leaf: unknown, depth: number): unknown => {
        let cur: unknown = leaf;
        for (let i = 0; i < depth; i++) cur = { wrap: cur };
        return cur;
      };
      const wrapMixed = (leaf: unknown, depth: number): unknown => {
        let cur: unknown = leaf;
        for (let i = 0; i < depth; i++) cur = i % 2 === 0 ? [cur] : { wrap: cur };
        return cur;
      };

      const secretRef = { __secretRef: true, ref: "sm://projects/p/secrets/s/versions/1", kind: "ads_secret" };

      // 1. SecretRef at exact depth boundary (depth = 16) is detected
      const refAtBoundary = wrapObj(secretRef, SECRET_REF_MAX_TRAVERSAL_DEPTH);
      expect(containsUnresolvedSecretRef(refAtBoundary)).toBe(true);

      // 2. SecretRef beyond depth boundary (depth = 17, 20) fails closed
      const refBeyond = wrapObj(secretRef, SECRET_REF_MAX_TRAVERSAL_DEPTH + 1);
      const refDeepMixed = wrapMixed(secretRef, SECRET_REF_MAX_TRAVERSAL_DEPTH + 4);
      expect(containsUnresolvedSecretRef(refBeyond)).toBe(true);
      expect(containsUnresolvedSecretRef(refDeepMixed)).toBe(true);

      // 3. Benign object at depth 16 (primitive leaf at depth 17) is allowed; object beyond depth 16 fails closed
      const benignWithin = wrapObj("ok", SECRET_REF_MAX_TRAVERSAL_DEPTH);
      const benignOverflowObj = wrapObj({ leaf: "ok" }, SECRET_REF_MAX_TRAVERSAL_DEPTH + 1);
      const benignOverflowArr = wrapMixed(["ok"], SECRET_REF_MAX_TRAVERSAL_DEPTH + 1);
      expect(containsUnresolvedSecretRef(benignWithin)).toBe(false);
      expect(containsUnresolvedSecretRef(benignOverflowObj)).toBe(true);
      expect(containsUnresolvedSecretRef(benignOverflowArr)).toBe(true);

      // 4. Depth overflow on sole field never produces FULL_ROLLBACK and emits zero empty update ops
      for (const deepVal of [refAtBoundary, refBeyond, refDeepMixed, benignOverflowObj, benignOverflowArr]) {
        const plan = rollbackOps({
          id: "deep01",
          at: "2026-12-20T00:00:00.000Z",
          account: "acme",
          product: "ads",
          tool: "ads_update_campaign",
          summary: "deep field",
          before: [{ entity: "campaign", resource_name: "customers/1/campaigns/5", values: { deep_field: deepVal } }],
        });
        expect(plan.status).toBe("SKIPPED_REDACTED_FIELDS");
        expect(plan.status).not.toBe("FULL_ROLLBACK");
        expect(plan.ops).toEqual([]);
        expect(plan.redactedSkipped).toHaveLength(1);
        expect(JSON.stringify(plan.ops)).not.toContain("__secretRef");
      }

      // 5. End-to-end ads_rollback with deep SecretRef + shallow benign field -> PARTIAL_ROLLBACK, zero __secretRef sent
      const e = appendChange("acme", {
        product: "ads",
        tool: "ads_update_campaign",
        summary: "deep ref plus status",
        before: [
          {
            entity: "campaign",
            resource_name: "customers/1/campaigns/5",
            values: {
              deep_secret: refDeepMixed,
              status: "ENABLED",
            },
          },
        ],
      });
      const out = await run("ads_rollback", { changeId: e.id, confirm: true });
      expect(out).toMatch(/^APPLIED/);
      expect(out).toContain("[Status: PARTIAL_ROLLBACK]");
      expect(customer.calls).toHaveLength(1);
      expect(customer.calls[0].ops).toEqual([
        { entity: "campaign", operation: "update", resource: { resource_name: "customers/1/campaigns/5", status: "ENABLED" } },
      ]);
      expect(JSON.stringify(customer.calls[0].ops)).not.toContain("__secretRef");
    });
  });
});
