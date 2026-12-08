/** Secret / API-key scanning - shared types. */

export type Severity = "low" | "medium" | "high" | "critical";

/** verified = matched a provider fingerprint; heuristic = entropy-flagged. */
export type Confidence = "verified" | "heuristic";

export interface SecretFinding {
  /** Stable rule id, e.g. "aws-access-key-id". */
  id: string;
  /** Human label, e.g. "AWS Access Key ID". */
  label: string;
  severity: Severity;
  confidence: Confidence;
  /** Masked value - never the raw secret. */
  masked: string;
  /** 1-based line number of the match. */
  line: number;
  /** 1-based column number of the match. */
  column: number;
  /** Offset of the match in the original input. */
  index: number;
  length: number;
  /** Short, action-first remediation guidance. */
  remediation: string;
}

export interface ScanResult {
  findings: SecretFinding[];
  inputLength: number;
  lineCount: number;
}
