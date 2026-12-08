/** Personal-data detection - shared types. */

export type PiiKind = "EMAIL" | "PHONE" | "IBAN" | "CARD" | "TCKN";

export type PiiSeverity = "medium" | "high";

export interface PiiFinding {
  /** Stable rule id, e.g. "email", "card-number". */
  id: string;
  kind: PiiKind;
  label: string;
  severity: PiiSeverity;
  /** Masked value: enough to recognise, never the whole thing. */
  masked: string;
  /** Offset of the match in the original input. */
  index: number;
  length: number;
}

export interface PiiScanResult {
  findings: PiiFinding[];
  inputLength: number;
}
