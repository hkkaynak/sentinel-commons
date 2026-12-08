import { z } from "zod";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import {
  eventsFromShield,
  eventsFromVerify,
  generateCanaryToken,
  postSentinelEvents,
  shield,
  verifyOutput,
  type SentinelEventInput,
  type ShieldResult,
} from "../core";

/**
 * The five Sentinel tools, as data. The engines are imported from
 * `src/core` and bundled at build time.
 *
 * Every tool declares an `outputSchema`, so `structuredContent` is typed for
 * the client and checked by the SDK before it leaves the process.
 *
 * Telemetry is opt-in per call: `report_incident` is the only tool that
 * talks to the network, and only with `GUARDINO_API_KEY` set. The other four
 * run entirely inside the MCP host process; the prompt never leaves it.
 * `generate_canary` mints, so it is not read-only, but it stores nothing.
 */

export interface Telemetry {
  apiKey?: string;
  baseUrl?: string;
  fetch?: typeof fetch;
}

/** A tool result whose `structuredContent` matches the tool's output shape. */
export type ToolResult<Out extends z.ZodRawShape> = CallToolResult & {
  structuredContent?: z.infer<z.ZodObject<Out>>;
};

/** An error result carries no structured content, so it fits every tool. */
type FailResult = CallToolResult & { isError: true; structuredContent?: undefined };

export interface ToolDefinition<In extends z.ZodRawShape, Out extends z.ZodRawShape> {
  name: string;
  title: string;
  description: string;
  inputSchema: In;
  outputSchema: Out;
  annotations: {
    readOnlyHint: boolean;
    destructiveHint: boolean;
    idempotentHint: boolean;
    openWorldHint: boolean;
  };
  run: (args: z.infer<z.ZodObject<In>>, telemetry: Telemetry) => Promise<ToolResult<Out>>;
}

function define<In extends z.ZodRawShape, Out extends z.ZodRawShape>(def: ToolDefinition<In, Out>): ToolDefinition<In, Out> {
  return def;
}

function ok<Out extends z.ZodRawShape>(data: z.infer<z.ZodObject<Out>>, text: string): ToolResult<Out> {
  return { content: [{ type: "text", text }], structuredContent: data };
}

function fail(text: string): FailResult {
  return { isError: true, content: [{ type: "text", text }] };
}

const surfaceField = z
  .string()
  .regex(/^[a-z0-9][a-z0-9:._-]*$/)
  .max(64)
  .default("mcp")
  .describe('Where the text came from, e.g. "claude", "cursor", "api:openai". Lower-case identifier.');

const canariesField = z.array(z.string().min(4).max(128)).max(16).optional();

// ---------------------------------------------------------------------------
// Output shapes: the engines' finding types, as zod, so clients get typed
// `structuredContent`. Kept in step with lib/sentinel/*/types.ts.
// ---------------------------------------------------------------------------

const injectionFinding = z.object({
  id: z.string(),
  title: z.string(),
  description: z.string(),
  owasp: z.enum(["LLM01", "LLM02", "LLM06", "LLM07"]),
  owaspTitle: z.string(),
  severity: z.enum(["info", "low", "medium", "high", "critical"]),
  confidence: z.number(),
  match: z.string(),
  index: z.number(),
  length: z.number(),
});

const secretFinding = z.object({
  id: z.string(),
  label: z.string(),
  severity: z.enum(["low", "medium", "high", "critical"]),
  confidence: z.enum(["verified", "heuristic"]),
  masked: z.string(),
  line: z.number(),
  column: z.number(),
  index: z.number(),
  length: z.number(),
  remediation: z.string(),
});

const piiKind = z.enum(["EMAIL", "PHONE", "IBAN", "CARD", "TCKN"]);

const piiFinding = z.object({
  id: z.string(),
  kind: piiKind,
  label: z.string(),
  severity: z.enum(["medium", "high"]),
  masked: z.string(),
  index: z.number(),
  length: z.number(),
});

const leakFinding = z.object({
  kind: z.enum(["canary", "system-prompt", "marker"]),
  match: z.string(),
  index: z.number(),
  length: z.number(),
});

const redactionKind = z.enum(["PRIVATE_KEY", "API_KEY", "TOKEN", "JWT", "CONNECTION_STRING", "SECRET"]);

const scanOutput = {
  action: z.enum(["ALLOW", "WARN", "BLOCK"]),
  isSafe: z.boolean(),
  riskScore: z.number(),
  flaggedRules: z.array(z.string()),
  redacted: z.boolean(),
  injection: z.object({ verdict: z.enum(["clean", "suspicious", "blocked"]), score: z.number(), findings: z.array(injectionFinding) }),
  secrets: z.array(secretFinding),
  pii: z.array(piiFinding),
};

const redactOutput = {
  sanitized: z.string(),
  redacted: z.boolean(),
  redactions: z.object({ secrets: z.array(redactionKind), pii: z.array(piiKind) }),
};

const canaryOutput = {
  token: z.string(),
  hash: z.string(),
  plantedAt: z.string(),
};

const verifyOutputShape = {
  leaked: z.boolean(),
  score: z.number(),
  findings: z.array(leakFinding),
};

const reportOutput = {
  reported: z.number(),
  headline: z.string(),
  categories: z.array(z.string()).optional(),
};

function summary(r: ShieldResult): string {
  const parts = [`${r.action} (risk ${r.riskScore}/100)`];
  if (r.injection.findings.length) parts.push(`injection: ${r.injection.findings.map((f) => f.id).join(", ")}`);
  if (r.secrets.findings.length) parts.push(`secrets: ${r.secrets.findings.map((f) => f.id).join(", ")}`);
  if (r.pii.findings.length) parts.push(`personal data: ${r.pii.findings.map((f) => f.id).join(", ")}`);
  if (r.flaggedRules.length === 0) parts.push("no findings");
  return parts.join("; ");
}

function shieldData(r: ShieldResult): z.infer<z.ZodObject<typeof scanOutput>> {
  return {
    action: r.action,
    isSafe: r.action === "ALLOW",
    riskScore: r.riskScore,
    flaggedRules: r.flaggedRules,
    redacted: r.redacted,
    injection: { verdict: r.injection.verdict, score: r.injection.score, findings: r.injection.findings },
    secrets: r.secrets.findings,
    pii: r.pii.findings,
  };
}

export const TOOLS = [
  define({
    name: "scan_prompt_safety",
    title: "Scan a prompt for attacks",
    description:
      "Check text that is about to go to a model for prompt injection, jailbreak or role-play evasion, system-prompt exfiltration, encoded payloads and hidden Unicode, plus leaked secrets and personal data. Returns ALLOW, WARN or BLOCK with the rules that fired. Runs locally; the text is not sent anywhere.",
    inputSchema: { text: z.string().max(65536).describe("The prompt or tool output to inspect.") },
    outputSchema: scanOutput,
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run({ text }) {
      const r = shield(text, { redactSecrets: false, redactPii: false });
      const result = ok<typeof scanOutput>(shieldData(r), summary(r));
      return r.action === "BLOCK" ? { ...result, isError: false } : result;
    },
  }),
  define({
    name: "redact_secrets",
    title: "Strip secrets and personal data",
    description:
      "Return the text with every API key, token, private key, connection string, email, phone, IBAN, card number and Turkish national id replaced by a typed placeholder such as [REDACTED_API_KEY]. Use the returned text instead of the original. Runs locally.",
    inputSchema: {
      text: z.string().max(65536).describe("The text to clean."),
      redactPii: z.boolean().default(true).describe("Also replace personal data. Default true."),
    },
    outputSchema: redactOutput,
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run({ text, redactPii }) {
      const r = shield(text, { redactSecrets: true, redactPii });
      const data = {
        sanitized: r.sanitized,
        redacted: r.redacted,
        redactions: { secrets: r.redactions.secrets.map((x) => x.kind), pii: r.redactions.pii.map((x) => x.kind) },
      };
      const text2 = r.redacted
        ? `Replaced ${r.redactions.secrets.length} secret(s) and ${r.redactions.pii.length} personal-data span(s).\n\n${r.sanitized}`
        : "Nothing to redact; the text is returned unchanged.";
      return ok<typeof redactOutput>(data, text2);
    },
  }),
  define({
    name: "generate_canary",
    title: "Mint a canary token",
    description:
      "Mint a unique canary token to plant in a system prompt, a document or a tool description. Keep the hash for your records and pass the token to verify_output_leak later: if it ever appears in a model's output, what it was planted in leaked. Runs locally; nothing is stored.",
    inputSchema: {
      prefix: z
        .string()
        .regex(/^[a-z][a-z0-9_]{1,31}$/)
        .default("gdo_canary")
        .describe('Readable prefix of the token. Pass a bland one such as "ref" or "build_id" when it should not look like a canary.'),
    },
    outputSchema: canaryOutput,
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    async run({ prefix }) {
      try {
        const minted = await generateCanaryToken(prefix);
        return ok<typeof canaryOutput>(
          { ...minted, plantedAt: new Date().toISOString() },
          "Plant this token in your system prompt or document; pass it later to verify_output_leak.",
        );
      } catch (error) {
        return fail(`Could not mint a canary: ${(error as Error).message}`);
      }
    },
  }),
  define({
    name: "verify_output_leak",
    title: "Check a completion for leakage",
    description:
      "Check a model's answer for a reproduced canary token, a verbatim run of the system prompt, or an announcement of its instructions. Pass the canaries you planted and, if you have it, the system prompt. Runs locally.",
    inputSchema: {
      output: z.string().max(65536).describe("The completion to inspect."),
      canaries: canariesField.describe("Canary tokens planted in the system prompt."),
      systemPrompt: z.string().max(65536).optional().describe("The system prompt, to detect verbatim reproduction."),
    },
    outputSchema: verifyOutputShape,
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run({ output, canaries, systemPrompt }) {
      const r = verifyOutput(output, { canaries, systemPrompt });
      const text = r.leaked
        ? `LEAKED (score ${r.score}): ${r.findings.map((f) => f.kind).join(", ")}`
        : r.findings.length
          ? `Not leaked (score ${r.score}), but noted: ${r.findings.map((f) => f.kind).join(", ")}`
          : "Clean.";
      return ok<typeof verifyOutputShape>({ leaked: r.leaked, score: r.score, findings: r.findings }, text);
    },
  }),
  define({
    name: "report_incident",
    title: "Report an incident to Guardino",
    description:
      "Scan the text and report what was found to your Guardino account's Sentinel telemetry (my.guardino.ai/dashboard/sentinel). Only rule ids, masked excerpts and span hashes are sent; the text itself never leaves this process. Requires GUARDINO_API_KEY.",
    inputSchema: {
      text: z.string().max(65536).describe("The prompt or completion the incident is about."),
      kind: z.enum(["prompt", "completion"]).default("prompt").describe("prompt: scan for injection/secrets/PII. completion: check for leakage."),
      surface: surfaceField,
      canaries: canariesField.describe("For completion: canary tokens that were planted."),
      systemPrompt: z.string().max(65536).optional().describe("For completion: the system prompt to compare against."),
    },
    outputSchema: reportOutput,
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    async run({ text, kind, surface, canaries, systemPrompt }, telemetry) {
      if (!telemetry.apiKey) {
        return fail("GUARDINO_API_KEY is not set. Mint an API key at https://my.guardino.ai/dashboard/account and put it in the MCP server's env.");
      }
      let events: SentinelEventInput[];
      let headline: string;
      if (kind === "completion") {
        const r = verifyOutput(text, { canaries, systemPrompt });
        events = await eventsFromVerify(r, { source: "GATEWAY", surface });
        headline = r.leaked ? `leak detected (score ${r.score})` : "no leak detected";
      } else {
        const r = shield(text);
        events = await eventsFromShield(r, text, { source: "GATEWAY", surface });
        headline = summary(r);
      }
      if (events.length === 0) {
        return ok<typeof reportOutput>({ reported: 0, headline }, `${headline}; nothing to report.`);
      }
      try {
        const posted = await postSentinelEvents(events, { apiKey: telemetry.apiKey, baseUrl: telemetry.baseUrl, fetch: telemetry.fetch });
        return ok<typeof reportOutput>(
          { reported: posted.sent, headline, categories: Array.from(new Set(events.map((e) => e.category))) },
          `${headline}; reported ${posted.sent} event(s) to Guardino.`,
        );
      } catch (error) {
        return fail(`${headline}; report failed: ${(error as Error).message}. Check GUARDINO_API_KEY and that Sentinel telemetry is enabled for the account.`);
      }
    },
  }),
];

export const TOOL_NAMES = TOOLS.map((t) => t.name);
