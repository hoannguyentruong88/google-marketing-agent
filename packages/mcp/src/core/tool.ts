// Every tool goes through here: adds the optional `account` param, resolves it,
// sanitizes outgoing MCP responses via the centralized redaction engine, and never throws.

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { AccountStore, Ctx } from "./context.js";
import { formatError } from "./errors.js";
import { redactString, redactValue } from "./redaction.js";

export type ToolResult = {
  content: { type: "text"; text: string }[];
  structuredContent?: Record<string, unknown>;
};

export const text = (t: string): ToolResult => ({ content: [{ type: "text", text: t }] });

const Account = z.string().optional().describe("Profile alias from accounts.json. Defaults to the session or default account");

function sanitizeResponseText(raw: string): string {
  const trimmed = raw.trimStart();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(raw);
      const rv = redactValue(parsed, { boundary: "mcp_response" });
      if (!rv.redacted) return raw;
      return JSON.stringify(rv.value, null, 2);
    } catch {
      // Not valid JSON; fall through to string redaction.
    }
  }
  const sr = redactString(raw, { boundary: "mcp_response" });
  return sr.redacted ? sr.value : raw;
}

/**
 * Sanitizes an outgoing MCP ToolResult before it crosses the application boundary.
 * Preserves non-sensitive responses byte-for-byte and fails closed on hostile/malformed results.
 */
export function sanitizeToolResult(result: ToolResult): ToolResult {
  try {
    if (!result || typeof result !== "object" || !Array.isArray(result.content)) {
      return text("[REDACTED:SANITIZATION_ERROR]");
    }
    const content = result.content.map((item) => {
      if (!item || typeof item !== "object" || item.type !== "text" || typeof item.text !== "string") {
        return { type: "text" as const, text: "[REDACTED:SANITIZATION_ERROR]" };
      }
      return { type: "text" as const, text: sanitizeResponseText(item.text) };
    });

    if (result.structuredContent !== undefined) {
      const rv = redactValue(result.structuredContent, { boundary: "mcp_response" });
      const structuredContent =
        rv.value && typeof rv.value === "object" && !Array.isArray(rv.value)
          ? (rv.value as Record<string, unknown>)
          : { value: rv.value };
      return { content, structuredContent };
    }

    return { content };
  } catch {
    return text("[REDACTED:SANITIZATION_ERROR]");
  }
}

export function defineTool(server: McpServer, store: AccountStore) {
  // noAccount: for guide / doctor / account tools that must work with zero profiles. No `account` param, no ctx.
  function tool<S extends z.ZodRawShape>(name: string, description: string, shape: S, handler: (args: z.infer<z.ZodObject<S>>) => Promise<ToolResult>, opts: { noAccount: true }): void;
  function tool<S extends z.ZodRawShape>(name: string, description: string, shape: S, handler: (args: z.infer<z.ZodObject<S>>, ctx: Ctx) => Promise<ToolResult>): void;
  function tool(name: string, description: string, shape: z.ZodRawShape, handler: (args: any, ctx: Ctx) => Promise<ToolResult>, opts?: { noAccount: true }) {
    const full = opts?.noAccount ? shape : { ...shape, account: Account };
    server.tool(name, description, full, async (args: any) => {
      try {
        const result = await handler(args, opts?.noAccount ? (undefined as never) : store.context(args.account));
        return sanitizeToolResult(result);
      } catch (err) {
        // formatError() already delegates to redactError({ boundary: "error" }); avoid double redaction.
        return text(`ERROR: ${formatError(err)}`);
      }
    });
  }
  return tool;
}

export type Tool = ReturnType<typeof defineTool>;
