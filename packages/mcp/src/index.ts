import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { AccountStore } from "./core/context.js";
import { formatError } from "./core/errors.js";
import { createRequire } from "node:module";
import { registerAll } from "./server.js";

/** Formats application-generated MCP transport/startup diagnostics safely via centralized redaction. */
export function formatTransportDiagnostic(prefix: string, err: unknown): string {
  return `${prefix}: ${formatError(err)}`;
}

export async function serve() {
  const server = new McpServer({ name: "google-marketing-agent", version: createRequire(import.meta.url)("../package.json").version });
  registerAll(server, new AccountStore()); // lenient on a broken config: setup_doctor reports it
  const transport = new StdioServerTransport();
  transport.onerror = (err) => {
    console.error(formatTransportDiagnostic("MCP transport error", err));
  };
  try {
    await server.connect(transport);
  } catch (err) {
    const safeMsg = formatTransportDiagnostic("MCP startup error", err);
    console.error(safeMsg);
    throw new Error(safeMsg);
  }
  console.error("google-marketing-agent MCP server running on stdio");
}
