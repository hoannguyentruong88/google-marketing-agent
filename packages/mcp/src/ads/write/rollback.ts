import { z } from "zod";
import { Tool, text } from "../../core/tool.js";
import { getChange, listChanges } from "../../core/changelog.js";
import { rollbackOps, type RollbackPlan } from "../../core/snapshot.js";
import { runAdsWrite } from "../../core/runner.js";
import { Confirm } from "./shared.js";

export type RollbackStatus =
  | "ROLLED_BACK"
  | "PARTIAL_ROLLBACK"
  | "SKIPPED_REDACTED_FIELDS"
  | "ALREADY_ROLLED_BACK"
  | "NO_REVERTIBLE_OPS"
  | "ROLLBACK_FAILED";

export function registerRollback(tool: Tool) {
  tool(
    "ads_rollback",
    "Revert one applied Google Ads change from the change log (changes_list shows IDs): restores prior values and removes " +
      "what it created. It restores the values logged at the time of the change, overwriting any later edits to the same fields. Anything it can't revert is listed. Dry run unless confirm=true",
    { changeId: z.string().min(1), confirm: Confirm },
    async ({ changeId, confirm }, ctx) => {
      const entry = getChange(ctx.alias, changeId);
      if (!entry) return text(`No change "${changeId}" for account ${ctx.alias}. Use changes_list to see recent IDs.`);
      if (entry.rollbackOf || entry.partialRollbackOf) {
        return text(`${entry.id} is itself a rollback; re-run the original change instead (nothing changed).`);
      }

      const history = listChanges(ctx.alias, Number.MAX_SAFE_INTEGER);
      const completed = history.find((e) => e.rollbackOf === changeId && e.rollbackStatus !== "PARTIAL_ROLLBACK");
      if (completed) return text(`Already rolled back by ${completed.id} — nothing changed`);

      let plan: RollbackPlan;
      try {
        plan = rollbackOps(entry);
      } catch (err) {
        return text(`REFUSED (nothing changed): ${err instanceof Error ? err.message : String(err)}`);
      }

      const { ops, skipped, redactedSkipped } = plan;
      const notReverted = skipped.length ? `\nNot reverted:\n- ${skipped.join("\n- ")}` : "";

      const priorPartial = history.find(
        (e) => e.partialRollbackOf === changeId || (e.rollbackOf === changeId && e.rollbackStatus === "PARTIAL_ROLLBACK"),
      );
      if (priorPartial) {
        const reason =
          redactedSkipped.length > 0
            ? `Prior partial rollback ${priorPartial.id} already restored non-sensitive fields, but redacted or unresolved fields remain unrestored (nothing further changed).`
            : `Prior partial rollback ${priorPartial.id} already applied reversible operations, but skipped items remain unrestored (nothing further changed).`;
        return text(`Status: PARTIAL_ROLLBACK (incomplete)\n${reason}${notReverted}`);
      }

      if (plan.status === "SKIPPED_REDACTED_FIELDS") {
        return text(
          `Status: SKIPPED_REDACTED_FIELDS (nothing changed)\nNo reversible fields remain for ${changeId}; all candidate fields were redacted or unresolved in the changelog and no empty update operation was sent.${notReverted}`,
        );
      }

      if (plan.status === "NO_REVERTIBLE_OPS" || !ops.length) {
        return text(`Status: NO_REVERTIBLE_OPS (nothing changed)\nNothing to revert for ${changeId}.${notReverted}`);
      }

      const isPartial = plan.status === "PARTIAL_ROLLBACK";
      const statusLabel: RollbackStatus = isPartial ? "PARTIAL_ROLLBACK" : "ROLLED_BACK";
      const summary = isPartial
        ? `Rollback of ${changeId} (${entry.tool}: ${entry.summary}): ${ops.length} operation(s) (${skipped.length} skipped) [Status: ${statusLabel}]${notReverted}`
        : `Rollback of ${changeId} (${entry.tool}: ${entry.summary}): ${ops.length} operation(s) [Status: ${statusLabel}]`;

      // Never write `rollbackOf` as a completed rollback marker when any fields were skipped.
      const extra: Record<string, unknown> = isPartial
        ? {
            partialRollbackOf: changeId,
            rollbackStatus: "PARTIAL_ROLLBACK",
            skippedFields: skipped,
            redactedSkippedFields: redactedSkipped,
          }
        : {
            rollbackOf: changeId,
            rollbackStatus: "ROLLED_BACK",
          };

      const result = await runAdsWrite(ctx, {
        tool: "ads_rollback",
        summary,
        ops,
        confirm,
        extra,
      });

      const first = result.content[0];
      if (first?.type === "text" && /^(?:DRY RUN )?FAILED\b/.test(first.text)) {
        return text(`Status: ROLLBACK_FAILED\n${first.text}`);
      }
      return result;
    }
  );
}
