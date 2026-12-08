import { GENERIC_ASSIGNMENT, SECRET_RULES } from "./rules";
import { HIGH_ENTROPY_BITS, shannonEntropy } from "./entropy";
import type { SecretFinding, Severity, ScanResult } from "./types";

export type { SecretFinding, ScanResult, Severity, Confidence } from "./types";
export { shannonEntropy } from "./entropy";

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

/** Mask a secret to first/last chars - never expose the raw value. */
export function mask(value: string): string {
  if (value.length <= 16) {
    // reveal only first 2 + last 1 for short tokens
    return value.slice(0, 2) + "•".repeat(Math.min(Math.max(1, value.length - 3), 10)) + value.slice(-1);
  }
  const dots = Math.min(12, value.length - 8);
  return `${value.slice(0, 4)}${"•".repeat(dots)}${value.slice(-4)}`;
}

/** Precompute line start offsets so locate() is cheap per finding. */
function lineStarts(input: string): number[] {
  const starts = [0];
  for (let i = 0; i < input.length; i++) {
    if (input[i] === "\n") starts.push(i + 1);
  }
  return starts;
}

function locate(starts: number[], index: number): { line: number; column: number } {
  // binary search for the last line start <= index
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= index) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo + 1, column: index - starts[lo] + 1 };
}

function overlaps(a: SecretFinding, b: SecretFinding): boolean {
  return a.index < b.index + b.length && b.index < a.index + a.length;
}

function priority(f: SecretFinding): number {
  return SEVERITY_RANK[f.severity] * 2 + (f.confidence === "verified" ? 1 : 0);
}

/** Scan text for hardcoded secrets and API keys. Pure + synchronous. */
export function scanSecrets(input: string): ScanResult {
  const text = input ?? "";
  const starts = lineStarts(text);
  const raw: SecretFinding[] = [];

  // 1) Provider fingerprints (verified).
  for (const rule of SECRET_RULES) {
    for (const m of text.matchAll(rule.regex)) {
      if (m.index === undefined) continue;
      const value = m[0];
      const loc = locate(starts, m.index);
      raw.push({
        id: rule.id,
        label: rule.label,
        severity: rule.severity,
        confidence: "verified",
        masked: mask(value),
        line: loc.line,
        column: loc.column,
        index: m.index,
        length: value.length,
        remediation: rule.remediation,
      });
    }
  }

  // 2) Generic key=value with a high-entropy value (heuristic).
  for (const m of text.matchAll(GENERIC_ASSIGNMENT)) {
    if (m.index === undefined) continue;
    const value = m[2];
    if (!value || shannonEntropy(value) < HIGH_ENTROPY_BITS) continue;
    const valueIndex = m.index + m[0].lastIndexOf(value);
    const loc = locate(starts, valueIndex);
    raw.push({
      id: "generic-secret",
      label: "High-entropy secret",
      severity: "medium",
      confidence: "heuristic",
      masked: mask(value),
      line: loc.line,
      column: loc.column,
      index: valueIndex,
      length: value.length,
      remediation: "Move the value to a secret manager; never hardcode it.",
    });
  }

  // 3) De-dup overlapping matches, keeping the highest-priority finding.
  raw.sort((a, b) => a.index - b.index || priority(b) - priority(a));
  const findings: SecretFinding[] = [];
  for (const f of raw) {
    const clash = findings.find((k) => overlaps(k, f));
    if (!clash) {
      findings.push(f);
    } else if (priority(f) > priority(clash)) {
      findings[findings.indexOf(clash)] = f;
    }
  }
  findings.sort((a, b) => a.index - b.index);

  return {
    findings,
    inputLength: text.length,
    lineCount: starts.length,
  };
}
