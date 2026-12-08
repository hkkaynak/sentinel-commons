/**
 * Guardino Sentinel - Headroom Context Compressor & Bifrost Gateway Envelope.
 *
 * Compresses repetitive tool outputs, server logs, and oversized JSON arrays
 * before LLM dispatch while strictly preserving error signals (FATAL, ERROR,
 * CRITICAL, Traceback, Exception), boundary items, and security alerts.
 */

export interface HeadroomCompressOptions {
  /** Keep first N lines/items intact (default: 3). */
  headLines?: number;
  /** Keep last N lines/items intact (default: 3). */
  tailLines?: number;
  /** Maximum characters before compression kicks in (default: 400). */
  minCharsToCompress?: number;
}

export interface HeadroomCompressionResult {
  compressedText: string;
  tokensBefore: number;
  tokensAfter: number;
  tokensSaved: number;
  preservedAlertLines: number;
  wasCompressed: boolean;
}

export interface BifrostGatewayConfig {
  virtualKeyId: string;
  primaryModel: string;
  fallbackModels?: string[];
  enableSemanticCache?: boolean;
  maxBudgetUsd?: number;
}

const CRITICAL_SIGNAL_REGEX =
  /\b(FATAL|ERROR|CRITICAL|SECURITY_ALERT|EXCEPTION|TRACEBACK|PANIC|DENIED|BLOCKED|CVE-\d{4}-\d+)\b/i;

export function estimateTokenCount(text: string): number {
  const cleaned = String(text || "");
  if (!cleaned) return 0;
  return Math.max(1, Math.ceil(cleaned.length / 4));
}

export function compressContextWithHeadroom(
  rawInput: string,
  options: HeadroomCompressOptions = {}
): HeadroomCompressionResult {
  const input = String(rawInput ?? "");
  const headCount = options.headLines ?? 3;
  const tailCount = options.tailLines ?? 3;
  const minChars = options.minCharsToCompress ?? 400;

  const tokensBefore = estimateTokenCount(input);

  if (input.length < minChars) {
    return {
      compressedText: input,
      tokensBefore,
      tokensAfter: tokensBefore,
      tokensSaved: 0,
      preservedAlertLines: 0,
      wasCompressed: false,
    };
  }

  const lines = input.split(/\r?\n/);
  if (lines.length <= headCount + tailCount + 2) {
    return {
      compressedText: input,
      tokensBefore,
      tokensAfter: tokensBefore,
      tokensSaved: 0,
      preservedAlertLines: 0,
      wasCompressed: false,
    };
  }

  const head = lines.slice(0, headCount);
  const tail = lines.slice(lines.length - tailCount);
  const middle = lines.slice(headCount, lines.length - tailCount);

  const criticalMiddle: string[] = [];
  let omittedCount = 0;

  for (const line of middle) {
    if (CRITICAL_SIGNAL_REGEX.test(line)) {
      criticalMiddle.push(line);
    } else {
      omittedCount++;
    }
  }

  if (omittedCount === 0) {
    return {
      compressedText: input,
      tokensBefore,
      tokensAfter: tokensBefore,
      tokensSaved: 0,
      preservedAlertLines: criticalMiddle.length,
      wasCompressed: false,
    };
  }

  const outputLines = [
    ...head,
    `[...HEADROOM_COMPRESSED: ${omittedCount} routine lines omitted, ${criticalMiddle.length} alert line(s) retained...]`,
    ...criticalMiddle,
    ...tail,
  ];

  const compressedText = outputLines.join("\n");
  const tokensAfter = estimateTokenCount(compressedText);
  const tokensSaved = Math.max(0, tokensBefore - tokensAfter);

  return {
    compressedText,
    tokensBefore,
    tokensAfter,
    tokensSaved,
    preservedAlertLines: criticalMiddle.length,
    wasCompressed: true,
  };
}

export function buildBifrostGatewayHeaders(
  config: BifrostGatewayConfig
): Record<string, string> {
  const headers: Record<string, string> = {
    "x-bf-vk": config.virtualKeyId,
    "x-bf-model": config.primaryModel,
    "x-bf-semantic-cache": config.enableSemanticCache === false ? "false" : "true",
  };

  if (config.fallbackModels && config.fallbackModels.length > 0) {
    headers["x-bf-fallbacks"] = config.fallbackModels.join(",");
  }

  if (typeof config.maxBudgetUsd === "number" && config.maxBudgetUsd > 0) {
    headers["x-bf-budget-usd"] = config.maxBudgetUsd.toFixed(2);
  }

  return headers;
}
