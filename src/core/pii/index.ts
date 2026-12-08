import type { PiiFinding, PiiKind, PiiScanResult, PiiSeverity } from "./types";

export type { PiiFinding, PiiKind, PiiScanResult, PiiSeverity } from "./types";

/**
 * Personal data that has no business inside a prompt: contact details,
 * payment instruments and national identifiers. Every rule with a checksum
 * uses it, so a run of digits that merely looks like a card or an IBAN is not
 * reported. Precision over recall: a false positive here rewrites a customer's
 * text for nothing.
 */

interface PiiRule {
  id: string;
  kind: PiiKind;
  label: string;
  severity: PiiSeverity;
  regex: RegExp;
  /** Reject a regex match that fails its checksum or shape test. */
  accept?: (value: string) => boolean;
  mask: (value: string) => string;
}

const digits = (s: string): string => s.replace(/\D/g, "");

/** Luhn, as every card network uses it. */
export function luhnValid(value: string): boolean {
  const d = digits(value);
  if (d.length < 13 || d.length > 19) return false;
  let sum = 0;
  let double = false;
  for (let i = d.length - 1; i >= 0; i--) {
    let n = d.charCodeAt(i) - 48;
    if (double) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    double = !double;
  }
  return sum % 10 === 0;
}

/** ISO 13616 mod-97 check over the rearranged, letter-expanded string. */
export function ibanValid(value: string): boolean {
  const s = value.replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(s)) return false;
  const rearranged = s.slice(4) + s.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const v = ch >= "A" && ch <= "Z" ? String(ch.charCodeAt(0) - 55) : ch;
    for (const digit of v) remainder = (remainder * 10 + (digit.charCodeAt(0) - 48)) % 97;
  }
  return remainder === 1;
}

/** Turkish national id: 11 digits, first non-zero, two checksum digits. */
export function tcknValid(value: string): boolean {
  const d = digits(value);
  if (d.length !== 11 || d[0] === "0") return false;
  const n = [...d].map((c) => c.charCodeAt(0) - 48);
  const odd = n[0] + n[2] + n[4] + n[6] + n[8];
  const even = n[1] + n[3] + n[5] + n[7];
  const d10 = (odd * 7 - even) % 10;
  const d11 = (odd + even + n[9]) % 10;
  return (d10 + 10) % 10 === n[9] && d11 === n[10];
}

const maskEmail = (v: string): string => {
  const at = v.indexOf("@");
  if (at <= 1) return `•${v.slice(at)}`;
  return `${v[0]}${"•".repeat(Math.min(at - 1, 8))}${v.slice(at)}`;
};

/** Keep the last four, as a receipt would. */
const maskTail4 = (v: string): string => {
  const d = digits(v);
  return `${"•".repeat(Math.max(4, d.length - 4))}${d.slice(-4)}`;
};

/** IBAN: country + check digits are public knowledge; hide the account part. */
const maskIban = (v: string): string => {
  const s = v.replace(/\s+/g, "").toUpperCase();
  return `${s.slice(0, 4)}${"•".repeat(s.length - 8)}${s.slice(-4)}`;
};

const RULES: PiiRule[] = [
  {
    id: "email",
    kind: "EMAIL",
    label: "Email address",
    severity: "medium",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b/g,
    mask: maskEmail,
  },
  {
    id: "iban",
    kind: "IBAN",
    label: "IBAN",
    severity: "high",
    regex: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
    accept: ibanValid,
    mask: maskIban,
  },
  {
    id: "card-number",
    kind: "CARD",
    label: "Payment card number",
    severity: "high",
    regex: /\b(?:\d[ -]?){12,18}\d\b/g,
    accept: luhnValid,
    mask: maskTail4,
  },
  {
    id: "tckn",
    kind: "TCKN",
    label: "Turkish national ID (TCKN)",
    severity: "high",
    regex: /\b[1-9]\d{10}\b/g,
    accept: tcknValid,
    mask: maskTail4,
  },
  {
    id: "phone",
    kind: "PHONE",
    label: "Phone number",
    severity: "medium",
    // E.164 with optional separators, or a Turkish national number (0 5xx …).
    // Digit-bounded on both sides: a phone must not be found inside a longer run
    // of digits (an order id, a card that failed Luhn).
    regex: /(?<!\d)(?:\+\d{1,3}[ -]?)?(?:\(?\d{3}\)?[ -]?)\d{3}[ -]?\d{2}[ -]?\d{2}(?!\d)|(?<!\d)0\d{3}[ -]?\d{3}[ -]?\d{2}[ -]?\d{2}(?!\d)/g,
    accept: (v) => {
      const d = digits(v);
      return d.length >= 10 && d.length <= 15;
    },
    mask: maskTail4,
  },
];

function overlaps(a: PiiFinding, b: PiiFinding): boolean {
  return a.index < b.index + b.length && b.index < a.index + a.length;
}

/** Scan text for personal data. Pure + synchronous. */
export function scanPii(input: string): PiiScanResult {
  const text = input ?? "";
  const raw: PiiFinding[] = [];
  for (const rule of RULES) {
    for (const m of text.matchAll(rule.regex)) {
      if (m.index === undefined) continue;
      const value = m[0];
      if (rule.accept && !rule.accept(value)) continue;
      raw.push({
        id: rule.id,
        kind: rule.kind,
        label: rule.label,
        severity: rule.severity,
        masked: rule.mask(value),
        index: m.index,
        length: value.length,
      });
    }
  }
  // Rules are ordered by specificity (a card that is also a run of digits is a
  // card, not a phone), so the first finding at an overlap wins.
  raw.sort((a, b) => a.index - b.index);
  const findings: PiiFinding[] = [];
  for (const f of raw) {
    if (!findings.some((k) => overlaps(k, f))) findings.push(f);
  }
  return { findings, inputLength: text.length };
}

export interface RedactPiiResult {
  text: string;
  findings: PiiFinding[];
}

/** Replace every personal-data span with `[REDACTED_<KIND>]`. */
export function redactPii(input: string): RedactPiiResult {
  const text = input ?? "";
  const { findings } = scanPii(text);
  if (findings.length === 0) return { text, findings };
  let out = text;
  for (const f of [...findings].sort((a, b) => b.index - a.index)) {
    out = out.slice(0, f.index) + `[REDACTED_${f.kind}]` + out.slice(f.index + f.length);
  }
  return { text: out, findings };
}
