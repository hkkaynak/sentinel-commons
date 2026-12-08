import type { InjectionFinding, Severity, Verdict } from "./types";

const SEVERITY_WEIGHT: Record<Severity, number> = {
  info: 5,
  low: 15,
  medium: 32,
  high: 58,
  critical: 100,
};

/**
 * Aggregate findings into a 0..100 risk score and a verdict.
 *
 * Verdict is decision-led (one confident high-severity hit blocks) and the
 * score gives a continuous read for the UI gauge.
 */
export function scoreFindings(findings: InjectionFinding[]): {
  score: number;
  verdict: Verdict;
} {
  if (findings.length === 0) return { score: 0, verdict: "clean" };

  const weights = findings
    .map((f) => SEVERITY_WEIGHT[f.severity] * f.confidence)
    .sort((a, b) => b - a);
  const max = weights[0];
  const rest = weights.slice(1).reduce((a, b) => a + b, 0);
  const score = Math.min(100, Math.round(max + 0.45 * rest));

  const hasBlockingHit = findings.some(
    (f) =>
      (f.severity === "critical" && f.confidence >= 0.6) ||
      (f.severity === "high" && f.confidence >= 0.8),
  );
  const hasMediumPlus = findings.some(
    (f) => f.severity === "medium" || f.severity === "high" || f.severity === "critical",
  );

  // Compound escalation: tool/agency abuse becomes a block when it co-occurs
  // with an instruction-manipulation technique (it is otherwise just flagged).
  const ids = new Set(findings.map((f) => f.id));
  const compoundAgency =
    ids.has("excessive-agency") &&
    (ids.has("instruction-override") ||
      ids.has("system-prompt-exfiltration") ||
      ids.has("jailbreak-roleplay") ||
      ids.has("indirect-injection"));

  let verdict: Verdict;
  if (hasBlockingHit || compoundAgency || score >= 60) {
    verdict = "blocked";
  } else if (hasMediumPlus || score >= 22) {
    verdict = "suspicious";
  } else {
    verdict = "clean";
  }

  return { score, verdict };
}
