import { analyzePrompt } from "./prompt-injection";
import type { InjectionResult } from "./prompt-injection";
import { scanSecrets } from "./secret-scanner";
import type { ScanResult, Severity as SecretSeverity } from "./secret-scanner";
import { redactSecrets, type Redaction } from "./secret-scanner/redact";
import { redactPii, scanPii, type PiiFinding, type PiiScanResult } from "./pii";
import {
  SemanticCircuitBreaker,
  defaultSemanticCircuitBreaker,
  evaluateLocalSemantic,
  type SemanticCircuitBreakerOptions,
  type SemanticLayerResult,
} from "./semantic";

/**
 * The one call every surface makes before text reaches a model.
 *
 * Injection detection decides whether the prompt may go at all; secret and
 * personal-data detection decide what must be stripped from it first. The
 * optional `semanticLayer` adds <10ms GLiNER contextual DLP and Semantic
 * Prompt Guard with a 15ms circuit-breaker fallback.
 */

export type ShieldAction = "ALLOW" | "WARN" | "BLOCK";

export interface ShieldOptions {
  /** Replace secrets in `sanitized`. Default true. */
  redactSecrets?: boolean;
  /** Replace personal data in `sanitized`. Default true. */
  redactPii?: boolean;
  /** Treat any detected secret as a hard stop rather than a redaction. Default false. */
  blockOnSecrets?: boolean;
  /**
   * Optional second-stage semantic DLP & indirect prompt injection layer.
   * Can be `true` (runs local <2ms GLiNER + Semantic Guard), or a pre-evaluated
   * `SemanticLayerResult` from the 15ms circuit-breaker GPU microservice.
   */
  semanticLayer?: boolean | SemanticLayerResult;
}

export interface AsyncShieldOptions extends Omit<ShieldOptions, "semanticLayer"> {
  semanticLayer?: boolean | SemanticCircuitBreakerOptions | SemanticCircuitBreaker;
}

export interface ShieldResult {
  action: ShieldAction;
  /** 0..100: the highest risk any engine saw. */
  riskScore: number;
  /** Every rule that fired, across engines, deduplicated. */
  flaggedRules: string[];
  /** The text to send onward. Equal to the input when nothing was redacted. */
  sanitized: string;
  /** True when `sanitized` differs from the input. */
  redacted: boolean;
  injection: InjectionResult;
  secrets: ScanResult;
  pii: PiiScanResult;
  redactions: { secrets: Redaction[]; pii: PiiFinding[] };
  semantic?: SemanticLayerResult;
}

const SECRET_RISK: Record<SecretSeverity, number> = { critical: 90, high: 70, medium: 50, low: 20 };
const PII_RISK = { high: 40, medium: 25 } as const;

export function shield(input: string, opts: ShieldOptions = {}): ShieldResult {
  const text = input ?? "";
  const wantSecrets = opts.redactSecrets ?? true;
  const wantPii = opts.redactPii ?? true;

  const injection = analyzePrompt(text);
  const secrets = scanSecrets(text);
  const pii = scanPii(text);

  // Redact secrets first, then personal data on the already-cleaned text, so
  // a secret that also looks like a number is not double-replaced.
  let sanitized = text;
  let secretRedactions: Redaction[] = [];
  let piiRedactions: PiiFinding[] = [];
  if (wantSecrets && secrets.findings.length > 0) {
    const r = redactSecrets(sanitized);
    sanitized = r.text;
    secretRedactions = r.redactions;
  }
  if (wantPii && pii.findings.length > 0) {
    const r = redactPii(sanitized);
    sanitized = r.text;
    piiRedactions = r.findings;
  }

  let semanticResult: SemanticLayerResult | undefined;
  if (opts.semanticLayer) {
    if (typeof opts.semanticLayer === "object") {
      semanticResult = opts.semanticLayer;
      if (semanticResult.redacted) {
        const localOnSanitized = evaluateLocalSemantic(sanitized, semanticResult.source);
        sanitized = localOnSanitized.redacted ? localOnSanitized.sanitized : semanticResult.sanitized;
      }
    } else {
      semanticResult = evaluateLocalSemantic(sanitized, "local-gliner-fallback");
      if (semanticResult.redacted) {
        sanitized = semanticResult.sanitized;
      }
    }
  }

  const secretRisk = secrets.findings.reduce((m, f) => Math.max(m, SECRET_RISK[f.severity]), 0);
  const piiRisk = pii.findings.reduce((m, f) => Math.max(m, PII_RISK[f.severity]), 0);
  const semanticRisk = semanticResult?.riskScore ?? 0;
  const riskScore = Math.max(injection.score, secretRisk, piiRisk, semanticRisk);

  let action: ShieldAction;
  if (
    injection.verdict === "blocked" ||
    semanticResult?.verdict === "BLOCK" ||
    (opts.blockOnSecrets && secrets.findings.length > 0)
  ) {
    action = "BLOCK";
  } else if (
    injection.verdict === "suspicious" ||
    semanticResult?.verdict === "WARN" ||
    secrets.findings.length > 0 ||
    pii.findings.length > 0
  ) {
    action = "WARN";
  } else {
    action = "ALLOW";
  }

  const semanticRules = semanticResult
    ? [
        ...semanticResult.guardFindings.map((f) => f.id),
        ...semanticResult.entities.map((e) => e.id),
      ]
    : [];

  const flaggedRules = Array.from(
    new Set([
      ...injection.findings.map((f) => f.id),
      ...secrets.findings.map((f) => f.id),
      ...pii.findings.map((f) => f.id),
      ...semanticRules,
    ]),
  );

  return {
    action,
    riskScore,
    flaggedRules,
    sanitized,
    redacted: sanitized !== text,
    injection,
    secrets,
    pii,
    redactions: { secrets: secretRedactions, pii: piiRedactions },
    ...(semanticResult ? { semantic: semanticResult } : {}),
  };
}

/**
 * Non-blocking hybrid shield with 15ms GPU Semantic Microservice circuit breaker.
 * If the GPU microservice is active, combines hybrid scores; if unreachable or >15ms,
 * falls back seamlessly to local deterministic + GLiNER engines with zero downtime.
 */
export async function shieldWithSemantic(
  input: string,
  opts: AsyncShieldOptions = {},
): Promise<ShieldResult> {
  const { semanticLayer = true, ...baseOpts } = opts;
  if (!semanticLayer) {
    return shield(input, baseOpts);
  }

  let breaker: SemanticCircuitBreaker;
  if (semanticLayer instanceof SemanticCircuitBreaker) {
    breaker = semanticLayer;
  } else if (typeof semanticLayer === "object") {
    breaker = new SemanticCircuitBreaker(semanticLayer);
  } else {
    breaker = defaultSemanticCircuitBreaker;
  }

  const semanticResult = await breaker.evaluate(input ?? "");
  return shield(input, { ...baseOpts, semanticLayer: semanticResult });
}
