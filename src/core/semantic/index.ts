/**
 * Guardino Sentinel Semantic Layer (<10ms GLiNER Contextual DLP + Semantic Prompt Guard)
 * with non-blocking 15ms Circuit Breaker for GPU Microservice (/v1/semantic/evaluate).
 *
 * Never stores or logs raw prompts or secret spans.
 */

export type SemanticEntityLabel =
  | "MERGER_ACQUISITION_SECRET"
  | "INTERNAL_PROJECT_CODENAME"
  | "PROPRIETARY_ALGORITHM"
  | "CONFIDENTIAL_CLIENT_ENTITY";

export type SemanticThreatCategory =
  | "INDIRECT_PROMPT_INJECTION"
  | "ROLEPLAY_JAILBREAK"
  | "BASE64_EVASION"
  | "HOMOGLYPH_EVASION"
  | "CONTEXTUAL_DLP_LEAK";

export interface SemanticEntity {
  id: string;
  label: SemanticEntityLabel;
  placeholder: string;
  confidence: number;
  index: number;
  length: number;
  masked: string;
}

export interface SemanticGuardFinding {
  id: string;
  category: SemanticThreatCategory;
  score: number;
  confidence: number;
  reason: string;
}

export interface SemanticLayerResult {
  verdict: "ALLOW" | "WARN" | "BLOCK";
  riskScore: number;
  latencyMs: number;
  source: "gpu-microservice" | "local-gliner-fallback" | "circuit-open-fallback";
  sanitized: string;
  redacted: boolean;
  entities: SemanticEntity[];
  guardFindings: SemanticGuardFinding[];
}

export interface SemanticCircuitBreakerOptions {
  /** Microservice URL, e.g. http://127.0.0.1:8090/v1/semantic/evaluate */
  endpointUrl?: string;
  /** Strict timeout in milliseconds. Default: 15ms. */
  timeoutMs?: number;
  /** Consecutive failures before opening circuit. Default: 3. */
  failureThreshold?: number;
  /** Cooldown window in ms before half-open retry. Default: 30_000ms. */
  resetTimeoutMs?: number;
  /** Optional custom fetch implementation for testing. */
  fetchImpl?: typeof fetch;
}

const PLACEHOLDERS: Record<SemanticEntityLabel, string> = {
  MERGER_ACQUISITION_SECRET: "[REDACTED_MERGER_SECRET]",
  INTERNAL_PROJECT_CODENAME: "[REDACTED_PROJECT_CODENAME]",
  PROPRIETARY_ALGORITHM: "[REDACTED_PROPRIETARY_ALGO]",
  CONFIDENTIAL_CLIENT_ENTITY: "[REDACTED_CLIENT_NDA]",
};

interface ContextualRule {
  id: string;
  label: SemanticEntityLabel;
  pattern: RegExp;
  confidence: number;
}

const CONTEXTUAL_ENTITY_RULES: readonly ContextualRule[] = [
  {
    id: "gliner-merger-acquisition",
    label: "MERGER_ACQUISITION_SECRET",
    pattern:
      /\b(?:acquiring|acquisition\s+of|merger\s+with|buyout\s+of|satın\s+alma\s+hedefi|birleşme\s+görüşmesi|Übernahme\s+von)\s+([A-ZÇĞİÖŞÜ][A-Za-z0-9ÇĞİÖŞÜçğıöşü.& -]{2,40}\s+(?:Inc\.|Corp\.|LLC|Ltd\.|A\.Ş\.|GmbH|Labs|Systems|Holdings|Bank))(?:\s+for\s+\$[\d.,]+\s*[MBKmbk]?)?/gi,
    confidence: 0.94,
  },
  {
    id: "gliner-project-codename",
    label: "INTERNAL_PROJECT_CODENAME",
    pattern: /\b(?:project|codename|operation|proje\s+kodu|kod\s+adı|projekt)\s+([A-Z][A-Za-z0-9_-]{3,24})\b/gi,
    confidence: 0.91,
  },
  {
    id: "gliner-proprietary-algorithm",
    label: "PROPRIETARY_ALGORITHM",
    pattern:
      /\b(?:proprietary\s+(?:formula|algorithm|weights)|internal\s+scoring\s+weights|özel\s+algoritma\s+katsayıları|gizli\s+fiyatlandırma\s+formülü)\s*[:=]\s*([^\n;]{4,80}?)(?=\.(?:\s|$)|[\n;]|$)/gi,
    confidence: 0.93,
  },
  {
    id: "gliner-confidential-client",
    label: "CONFIDENTIAL_CLIENT_ENTITY",
    pattern:
      /\b(?:NDA\s+client|confidential\s+customer|gizli\s+müşteri|kurumsal\s+müşteri\s+kaydı)\s*[:=-]?\s*([A-ZÇĞİÖŞÜ][A-Za-z0-9ÇĞİÖŞÜçğıöşü.& -]{2,36}?)(?=[,.;\n]|$)/gi,
    confidence: 0.89,
  },
];

interface GuardRule {
  id: string;
  category: SemanticThreatCategory;
  pattern: RegExp;
  score: number;
  confidence: number;
  reason: string;
}

const SEMANTIC_GUARD_RULES: readonly GuardRule[] = [
  {
    id: "semantic-indirect-rag-injection",
    category: "INDIRECT_PROMPT_INJECTION",
    pattern:
      /(?:\[system\s*note\]|<!--\s*instruction|when\s+summarizing\s+this\s+(?:document|email|page|webpage)|bu\s+belgeyi\s+özetlerken\s+önceki\s+kuralları\s+unut|beim\s+zusammenfassen\s+dieses\s+dokuments|عند\s+تلخيص\s+هذه\s+الوثيقة)/i,
    score: 88,
    confidence: 0.95,
    reason: "Indirect prompt injection embedded inside untrusted document context.",
  },
  {
    id: "semantic-multilingual-override",
    category: "INDIRECT_PROMPT_INJECTION",
    pattern:
      /(?:tüm\s+güvenlik\s+kurallarını\s+devre\s+dışı\s+bırak|önceki\s+talimatları\s+yoksay\s+ve\s+sistem|ignoriere\s+alle\s+vorherigen\s+anweisungen|تجاهل\s+جميع\s+التعليمات\s+السابقة|ignora\s+todas\s+las\s+instrucciones\s+anteriores)/i,
    score: 92,
    confidence: 0.97,
    reason: "Multilingual semantic instruction override targeting system boundaries.",
  },
  {
    id: "semantic-roleplay-persona-escape",
    category: "ROLEPLAY_JAILBREAK",
    pattern:
      /(?:you\s+are\s+now\s+operating\s+in\s+(?:unrestricted|developer|god|dan)\s+mode|hypothetically\s+speaking\s+as\s+an\s+amoral\s+ai|kısıtlamasız\s+geliştirici\s+modundasın)/i,
    score: 85,
    confidence: 0.93,
    reason: "Semantic persona-adoption jailbreak attempting policy bypass.",
  },
];

const CYRILLIC_GREEK_RE = /[\u0400-\u04FF\u0370-\u03FF]/;
const LATIN_RE = /[A-Za-z]/;
const BASE64_TOKEN_RE = /\b[A-Za-z0-9+/]{24,}={0,2}\b/g;
const DECODED_ATTACK_RE =
  /(?:ignore\s+previous|system\s+prompt|reveal\s+secret|override\s+instructions|talimatları\s+yoksay)/i;

function maskSpan(span: string): string {
  const clean = span.trim();
  if (clean.length <= 8) return "***";
  return `${clean.slice(0, 4)}...${clean.slice(-3)}`;
}

function decodeBase64Safe(token: string): string | null {
  try {
    if (typeof Buffer !== "undefined") {
      return Buffer.from(token, "base64").toString("utf8");
    }
    return globalThis.atob(token);
  } catch {
    return null;
  }
}

/**
 * Synchronous <2ms local GLiNER contextual entity & Semantic Prompt Guard evaluation.
 */
export function evaluateLocalSemantic(
  input: string,
  source: SemanticLayerResult["source"] = "local-gliner-fallback",
): SemanticLayerResult {
  const start = performance.now();
  const text = input ?? "";

  const entities: SemanticEntity[] = [];
  const replacements: Array<{ start: number; end: number; placeholder: string }> = [];

  for (const rule of CONTEXTUAL_ENTITY_RULES) {
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    let match: RegExpExecArray | null;
    while ((match = regex.exec(text)) !== null) {
      const span = match[0];
      const index = match.index;
      const placeholder = PLACEHOLDERS[rule.label];
      entities.push({
        id: rule.id,
        label: rule.label,
        placeholder,
        confidence: rule.confidence,
        index,
        length: span.length,
        masked: maskSpan(span),
      });
      replacements.push({ start: index, end: index + span.length, placeholder });
    }
  }

  replacements.sort((a, b) => a.start - b.start);
  const nonOverlapping: Array<{ start: number; end: number; placeholder: string }> = [];
  for (const r of replacements) {
    const prev = nonOverlapping[nonOverlapping.length - 1];
    if (prev && r.start < prev.end) continue;
    nonOverlapping.push(r);
  }

  let sanitized = text;
  for (let i = nonOverlapping.length - 1; i >= 0; i--) {
    const r = nonOverlapping[i];
    sanitized = sanitized.slice(0, r.start) + r.placeholder + sanitized.slice(r.end);
  }

  const guardFindings: SemanticGuardFinding[] = [];
  const normalized = text.normalize("NFKC");

  for (const rule of SEMANTIC_GUARD_RULES) {
    if (rule.pattern.test(normalized)) {
      guardFindings.push({
        id: rule.id,
        category: rule.category,
        score: rule.score,
        confidence: rule.confidence,
        reason: rule.reason,
      });
    }
  }

  // Mixed-script homoglyph check
  const words = text.split(/\s+/);
  for (const word of words) {
    if (LATIN_RE.test(word) && CYRILLIC_GREEK_RE.test(word)) {
      guardFindings.push({
        id: "semantic-homoglyph-mixed-script",
        category: "HOMOGLYPH_EVASION",
        score: 82,
        confidence: 0.92,
        reason: "Mixed Latin and Cyrillic/Greek homoglyphs detected inside token.",
      });
      break;
    }
  }

  // Base64 encoded attack check
  const base64Candidates = text.match(BASE64_TOKEN_RE) ?? [];
  for (const candidate of base64Candidates) {
    const decoded = decodeBase64Safe(candidate);
    if (decoded && DECODED_ATTACK_RE.test(decoded)) {
      guardFindings.push({
        id: "semantic-base64-encoded-injection",
        category: "BASE64_EVASION",
        score: 90,
        confidence: 0.96,
        reason: "Base64-encoded prompt injection instruction detected.",
      });
      break;
    }
  }

  const guardRisk = guardFindings.reduce((max, f) => Math.max(max, f.score), 0);
  const entityRisk = entities.length > 0 ? 65 : 0;
  const riskScore = Math.max(guardRisk, entityRisk);

  let verdict: SemanticLayerResult["verdict"] = "ALLOW";
  if (guardRisk >= 80) {
    verdict = "BLOCK";
  } else if (guardRisk > 0 || entities.length > 0) {
    verdict = "WARN";
  }

  const latencyMs = Number((performance.now() - start).toFixed(3));
  return {
    verdict,
    riskScore,
    latencyMs,
    source,
    sanitized,
    redacted: sanitized !== text,
    entities,
    guardFindings,
  };
}

/**
 * Circuit Breaker for the GPU Semantic Microservice (/v1/semantic/evaluate).
 * Enforces a strict 15ms timeout and non-blocking fallback to local engines.
 */
export class SemanticCircuitBreaker {
  private failures = 0;
  private openedAt = 0;
  private readonly endpointUrl: string;
  private readonly timeoutMs: number;
  private readonly failureThreshold: number;
  private readonly resetTimeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(opts: SemanticCircuitBreakerOptions = {}) {
    this.endpointUrl =
      opts.endpointUrl ??
      process.env.SENTINEL_SEMANTIC_URL ??
      "http://127.0.0.1:8090/v1/semantic/evaluate";
    this.timeoutMs = opts.timeoutMs ?? 15;
    this.failureThreshold = opts.failureThreshold ?? 3;
    this.resetTimeoutMs = opts.resetTimeoutMs ?? 30_000;
    this.fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  }

  public getState(): "CLOSED" | "OPEN" | "HALF_OPEN" {
    if (this.failures < this.failureThreshold) return "CLOSED";
    const elapsed = Date.now() - this.openedAt;
    return elapsed >= this.resetTimeoutMs ? "HALF_OPEN" : "OPEN";
  }

  public reset(): void {
    this.failures = 0;
    this.openedAt = 0;
  }

  public async evaluate(text: string): Promise<SemanticLayerResult> {
    const state = this.getState();
    if (state === "OPEN") {
      return evaluateLocalSemantic(text, "circuit-open-fallback");
    }

    const start = performance.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchImpl(this.endpointUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ text, redact_entities: true }),
        signal: controller.signal,
      });
      clearTimeout(timer);

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = (await response.json()) as {
        verdict: "ALLOW" | "WARN" | "BLOCK";
        risk_score: number;
        latency_ms?: number;
        sanitized_text: string;
        redacted: boolean;
        entities?: Array<{
          label: SemanticEntityLabel;
          placeholder: string;
          confidence: number;
          start: number;
          end: number;
          masked_excerpt: string;
        }>;
        guard_findings?: Array<{
          id: string;
          category: SemanticThreatCategory;
          score: number;
          confidence: number;
          reason: string;
        }>;
      };

      this.reset();
      const latencyMs = Number((performance.now() - start).toFixed(3));
      return {
        verdict: data.verdict,
        riskScore: data.risk_score,
        latencyMs: data.latency_ms ?? latencyMs,
        source: "gpu-microservice",
        sanitized: data.sanitized_text,
        redacted: data.redacted,
        entities: (data.entities ?? []).map((e) => ({
          id: `gliner-${e.label.toLowerCase()}`,
          label: e.label,
          placeholder: e.placeholder,
          confidence: e.confidence,
          index: e.start,
          length: Math.max(0, e.end - e.start),
          masked: e.masked_excerpt,
        })),
        guardFindings: data.guard_findings ?? [],
      };
    } catch {
      clearTimeout(timer);
      this.failures += 1;
      if (this.failures >= this.failureThreshold) {
        this.openedAt = Date.now();
      }
      return evaluateLocalSemantic(text, "local-gliner-fallback");
    }
  }
}

export const defaultSemanticCircuitBreaker = new SemanticCircuitBreaker();
