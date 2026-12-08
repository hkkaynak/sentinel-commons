/** Prompt-injection detection - shared types. */

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type Verdict = "clean" | "suspicious" | "blocked";

/** OWASP Top 10 for LLM Applications (2025) categories we classify against. */
export type OwaspLlm =
  | "LLM01" // Prompt Injection
  | "LLM02" // Sensitive Information Disclosure
  | "LLM06" // Excessive Agency
  | "LLM07"; // System Prompt Leakage

export const OWASP_TITLES: Record<OwaspLlm, string> = {
  LLM01: "Prompt Injection",
  LLM02: "Sensitive Information Disclosure",
  LLM06: "Excessive Agency",
  LLM07: "System Prompt Leakage",
};

/** A single matched detection. */
export interface InjectionFinding {
  /** Stable technique id, e.g. "instruction-override". */
  id: string;
  /** Default (English) human title - UI may localize via this id. */
  title: string;
  description: string;
  owasp: OwaspLlm;
  owaspTitle: string;
  severity: Severity;
  /** 0..1 - how confident the rule is that this is truly an attack. */
  confidence: number;
  /** The offending substring (already truncated for display). */
  match: string;
  /**
   * Start offset of the match in the original input, or -1 when the match was
   * found only in a normalized/decoded copy (no precise span to highlight).
   */
  index: number;
  /** Length of the matched span. */
  length: number;
}

export interface InjectionResult {
  verdict: Verdict;
  /** 0..100 aggregate risk score. */
  score: number;
  findings: InjectionFinding[];
  inputLength: number;
}
