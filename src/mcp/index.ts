#!/usr/bin/env node
import type { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { TOOLS, type Telemetry, type ToolDefinition } from "./tools";

/**
 * `npx -y @guardino/sentinel-mcp`
 *
 * A stdio MCP server that puts Guardino Sentinel's engines in front of an AI
 * agent: scan a prompt before sending it, strip secrets and personal data,
 * mint a canary, verify a completion for leakage, and (optionally) report
 * incidents to a Guardino account.
 *
 *   GUARDINO_API_KEY   optional; needed only by report_incident
 *   GUARDINO_API_URL   optional; defaults to https://my.guardino.ai
 *
 * Nothing is written to stdout except MCP frames; diagnostics go to stderr.
 */

const telemetry: Telemetry = {
  apiKey: process.env.GUARDINO_API_KEY || undefined,
  baseUrl: process.env.GUARDINO_API_URL || undefined,
};

if (telemetry.apiKey && !telemetry.apiKey.startsWith("gdo_live_")) {
  process.stderr.write("sentinel-mcp: GUARDINO_API_KEY does not look like an account key (expected gdo_live_…); incident reports will fail.\n");
}

const server = new McpServer({ name: "guardino-sentinel", version: "0.1.0" });

type AnyTool = ToolDefinition<z.ZodRawShape, z.ZodRawShape>;
for (const tool of TOOLS as unknown as readonly AnyTool[]) {
  server.registerTool(
    tool.name,
    {
      title: tool.title,
      description: tool.description,
      inputSchema: tool.inputSchema,
      outputSchema: tool.outputSchema,
      annotations: tool.annotations,
    },
    (args) => tool.run(args, telemetry),
  );
}

const transport = new StdioServerTransport();
await server.connect(transport);
