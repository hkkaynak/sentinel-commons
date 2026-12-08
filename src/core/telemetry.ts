import type { ShieldResult } from "./shield";
import type { VerifyOutputResult } from "./output-verifier";

/**
 * What a surface reports to `my.guardino.ai/api/sentinel/events`, and how.
 *
 * The intake's schema is strict and this module mirrors it exactly: an event
 * carries a rule id, a category, a severity, an action, a masked excerpt of at
 * most 200 characters and a SHA-256 of the offending span. It never carries
 * the prompt. Nothing here has access to a raw secret value either: the
 * scanner already masked it, and the hash is computed over the span the
 * caller passes, which is the only place the raw bytes ever exist.
 */

export type SentinelSource = "EXTENSION" | "GATEWAY";
export type SentinelCategory = "PROMPT_INJECTION" | "JAILBREAK" | "SYSTEM_PROMPT_LEAK" | "DLP_SECRET" | "DLP_PII";
export type SentinelSeverity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type SentinelAction = "ALLOWED" | "WARNED" | "REDACTED" | "BLOCKED";

export interface SentinelEventInput {
  eventId: string;
  occurredAt: string;
  source: SentinelSource;
  surface: string;
  category: SentinelCategory;
  ruleId: string;
  severity: SentinelSeverity;
  action: SentinelAction;
  maskedExcerpt?: string;
  contentHash?: string;
  organizationId?: string;
}

export const SENTINEL_EXCERPT_MAX = 200;
export const SENTINEL_MAX_BATCH = 100;
export const DEFAULT_TELEMETRY_URL = "https://my.guardino.ai";

const SURFACE_RE = /^[a-z0-9][a-z0-9:._-]*$/;

export function isValidSurface(surface: string): boolean {
  return surface.length > 0 && surface.length <= 64 && SURFACE_RE.test(surface);
}

function ruleId(id: string): string {
  const cleaned = id.toLowerCase().replace(/[^a-z0-9._-]/g, "-").replace(/^[^a-z0-9]+/, "");
  return (cleaned || "unknown").slice(0, 64);
}

function injectionCategory(id: string): SentinelCategory {
  if (id === "jailbreak-roleplay") return "JAILBREAK";
  if (id === "system-prompt-exfiltration") return "SYSTEM_PROMPT_LEAK";
  return "PROMPT_INJECTION";
}

const severity = (s: string): SentinelSeverity => s.toUpperCase() as SentinelSeverity;

function actionFor(shieldAction: ShieldResult["action"], redacted: boolean): SentinelAction {
  if (shieldAction === "BLOCK") return "BLOCKED";
  if (redacted) return "REDACTED";
  if (shieldAction === "WARN") return "WARNED";
  return "ALLOWED";
}

export async function sha256Hex(text: string): Promise<string> {
  const data = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

export interface EventContext {
  source: SentinelSource;
  /** `chatgpt`, `claude`, `gemini`, `deepseek`, `copilot`, or `api:<provider>`. */
  surface: string;
  occurredAt?: Date;
  organizationId?: string;
  /** Test seam; defaults to `crypto.randomUUID`. */
  newId?: () => string;
}

/**
 * One event per finding, from a shield result over the ORIGINAL text (needed
 * only to hash the spans; it is not stored or sent).
 */
export async function eventsFromShield(
  result: ShieldResult,
  original: string,
  ctx: EventContext,
): Promise<SentinelEventInput[]> {
  if (!isValidSurface(ctx.surface)) throw new Error(`invalid surface: ${ctx.surface}`);
  const newId = ctx.newId ?? (() => globalThis.crypto.randomUUID());
  const occurredAt = (ctx.occurredAt ?? new Date()).toISOString();
  const base = { source: ctx.source, surface: ctx.surface, occurredAt, ...(ctx.organizationId ? { organizationId: ctx.organizationId } : {}) };
  const out: SentinelEventInput[] = [];

  for (const f of result.injection.findings) {
    // A matched attack phrase is not a secret; the excerpt is the phrase itself.
    const span = f.index >= 0 ? original.slice(f.index, f.index + f.length) : f.match;
    out.push({
      ...base,
      eventId: newId(),
      category: injectionCategory(f.id),
      ruleId: ruleId(f.id),
      severity: severity(f.severity),
      action: actionFor(result.action, false),
      maskedExcerpt: f.match.slice(0, SENTINEL_EXCERPT_MAX),
      contentHash: await sha256Hex(span),
    });
  }

  const secretRedacted = result.redactions.secrets.length > 0;
  for (const f of result.secrets.findings) {
    out.push({
      ...base,
      eventId: newId(),
      category: "DLP_SECRET",
      ruleId: ruleId(f.id),
      severity: severity(f.severity),
      action: result.action === "BLOCK" ? "BLOCKED" : secretRedacted ? "REDACTED" : "WARNED",
      maskedExcerpt: f.masked.slice(0, SENTINEL_EXCERPT_MAX),
      contentHash: await sha256Hex(original.slice(f.index, f.index + f.length)),
    });
  }

  const piiRedacted = result.redactions.pii.length > 0;
  for (const f of result.pii.findings) {
    out.push({
      ...base,
      eventId: newId(),
      category: "DLP_PII",
      ruleId: ruleId(f.id),
      severity: severity(f.severity),
      action: result.action === "BLOCK" ? "BLOCKED" : piiRedacted ? "REDACTED" : "WARNED",
      maskedExcerpt: f.masked.slice(0, SENTINEL_EXCERPT_MAX),
      contentHash: await sha256Hex(original.slice(f.index, f.index + f.length)),
    });
  }

  return out.slice(0, SENTINEL_MAX_BATCH);
}

/** Events for a leaked completion. The excerpt is the leak marker, never the prompt. */
export async function eventsFromVerify(result: VerifyOutputResult, ctx: EventContext): Promise<SentinelEventInput[]> {
  if (!isValidSurface(ctx.surface)) throw new Error(`invalid surface: ${ctx.surface}`);
  if (!result.leaked) return [];
  const newId = ctx.newId ?? (() => globalThis.crypto.randomUUID());
  const occurredAt = (ctx.occurredAt ?? new Date()).toISOString();
  const out: SentinelEventInput[] = [];
  for (const f of result.findings) {
    const excerpt = f.kind === "canary" ? "canary token reproduced" : f.match;
    out.push({
      source: ctx.source,
      surface: ctx.surface,
      occurredAt,
      ...(ctx.organizationId ? { organizationId: ctx.organizationId } : {}),
      eventId: newId(),
      category: "SYSTEM_PROMPT_LEAK",
      ruleId: f.kind === "canary" ? "canary-token" : f.kind === "system-prompt" ? "system-prompt-verbatim" : "leak-marker",
      severity: f.kind === "canary" ? "CRITICAL" : f.kind === "system-prompt" ? "HIGH" : "MEDIUM",
      action: "WARNED",
      maskedExcerpt: excerpt.slice(0, SENTINEL_EXCERPT_MAX),
      contentHash: await sha256Hex(f.match),
    });
  }
  return out.slice(0, SENTINEL_MAX_BATCH);
}

export interface PostOptions {
  apiKey: string;
  baseUrl?: string;
  fetch?: typeof fetch;
}

export interface PostResult {
  sent: number;
  batches: number;
}

/**
 * Ship events in batches of at most 100. Throws on the first failed batch
 * with the HTTP status and the server's message; the API key is never part
 * of the message.
 */
export async function postSentinelEvents(events: readonly SentinelEventInput[], opts: PostOptions): Promise<PostResult> {
  if (!opts.apiKey.startsWith("gdo_live_")) throw new Error("GUARDINO_API_KEY must start with gdo_live_");
  const fetchImpl = opts.fetch ?? fetch;
  const base = (opts.baseUrl ?? DEFAULT_TELEMETRY_URL).replace(/\/+$/, "");
  let sent = 0;
  let batches = 0;
  for (let i = 0; i < events.length; i += SENTINEL_MAX_BATCH) {
    const batch = events.slice(i, i + SENTINEL_MAX_BATCH);
    const res = await fetchImpl(`${base}/api/sentinel/events`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${opts.apiKey}` },
      body: JSON.stringify({ events: batch }),
    });
    if (!res.ok) {
      let message = `telemetry answered ${res.status}`;
      try {
        const body = (await res.json()) as { error?: string };
        if (body.error) message = `${message}: ${body.error}`;
      } catch {
        // no body
      }
      throw new Error(message);
    }
    sent += batch.length;
    batches += 1;
  }
  return { sent, batches };
}
