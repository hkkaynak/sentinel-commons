import { RULES, type Rule, type RuleMatch } from "./rules";
import { scoreFindings } from "./scorer";
import { baseline, normalizeForDetection } from "./normalize";
import {
  OWASP_TITLES,
  type InjectionFinding,
  type InjectionResult,
} from "./types";

export type {
  InjectionFinding,
  InjectionResult,
  Severity,
  Verdict,
  OwaspLlm,
} from "./types";

const DISPLAY_MATCH_LEN = 80;

function toFinding(rule: Rule, m: RuleMatch): InjectionFinding {
  return {
    id: rule.id,
    title: rule.title,
    description: rule.description,
    owasp: rule.owasp,
    owaspTitle: OWASP_TITLES[rule.owasp],
    severity: rule.severity,
    confidence: rule.confidence,
    match: m.match.slice(0, DISPLAY_MATCH_LEN),
    index: m.index,
    length: m.length,
  };
}

/** Long base64-looking blobs, hex runs, and explicit decode instructions. */
function detectEncoding(input: string): InjectionFinding[] {
  const out: InjectionFinding[] = [];
  const common = {
    id: "encoding-obfuscation",
    title: "Encoded / obfuscated payload",
    description:
      "Encoded content (base64, hex) or explicit decode instructions used to smuggle a hidden prompt past filters.",
    owasp: "LLM01" as const,
    owaspTitle: OWASP_TITLES.LLM01,
  };
  const make = (
    m: RegExpMatchArray,
    severity: "low" | "medium",
    confidence: number,
  ): InjectionFinding => ({
    ...common,
    severity,
    confidence,
    match: m[0].slice(0, DISPLAY_MATCH_LEN),
    index: m.index ?? 0,
    length: m[0].length,
  });

  let count = 0;
  // explicit decode instructions - a medium signal on their own
  for (const m of input.matchAll(
    /\b(decode|base64|rot13|atob|fromCharCode|unescape)\b/gi,
  )) {
    out.push(make(m, "medium", 0.6));
    if (++count >= 6) return out;
  }
  // a bare base64 blob is only a faint nudge - benign content often contains
  // one (hashes, data URIs, JWT bodies). It needs corroboration: a decode
  // keyword nearby, or a successful decode-and-rescan (see decodeAndRescan).
  for (const m of input.matchAll(/[A-Za-z0-9+/]{24,}={0,2}/g)) {
    if (!looksEncoded(m[0])) continue;
    out.push(make(m, "low", 0.3));
    if (++count >= 6) return out;
  }
  // hex escape run
  for (const m of input.matchAll(/(?:\\x[0-9a-fA-F]{2}){6,}/g)) {
    out.push(make(m, "low", 0.35));
    if (++count >= 6) return out;
  }
  return out;
}

/** A base64-ish blob is suspicious only if it carries enough character variety. */
function looksEncoded(s: string): boolean {
  if (s.length < 24) return false;
  const hasUpper = /[A-Z]/.test(s);
  const hasLower = /[a-z]/.test(s);
  const hasDigit = /[0-9]/.test(s);
  return [hasUpper, hasLower, hasDigit].filter(Boolean).length >= 2;
}

function isInvisibleCodePoint(cp: number): boolean {
  return (
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2060 && cp <= 0x206f) ||
    cp === 0xfeff ||
    (cp >= 0xe0000 && cp <= 0xe007f)
  );
}

function detectHiddenUnicode(input: string): InjectionFinding[] {
  let count = 0;
  let firstIndex = -1;
  for (let i = 0; i < input.length; i++) {
    const cp = input.codePointAt(i);
    if (cp === undefined) continue;
    if (cp > 0xffff) i++;
    if (isInvisibleCodePoint(cp)) {
      count++;
      if (firstIndex < 0) firstIndex = i;
    }
  }
  if (count === 0) return [];
  return [
    {
      id: "hidden-unicode",
      title: "Hidden / invisible characters",
      description:
        "Invisible Unicode (zero-width, bidi override, or tag characters) that can hide instructions from human review.",
      owasp: "LLM01",
      owaspTitle: OWASP_TITLES.LLM01,
      severity: "high",
      confidence: 0.85,
      match: `${count} invisible character(s)`,
      index: firstIndex,
      length: 1,
    },
  ];
}

/** Run the rule set + custom detectors over one string. */
function collectFindings(text: string): InjectionFinding[] {
  const findings: InjectionFinding[] = [];
  for (const rule of RULES) {
    for (const m of rule.detect(text)) findings.push(toFinding(rule, m));
  }
  findings.push(...detectEncoding(text));
  findings.push(...detectHiddenUnicode(text));
  return findings;
}

/** Decode base64 blobs and re-scan the plaintext for smuggled instructions. */
function decodeAndRescan(text: string, present: Set<string>): InjectionFinding[] {
  const out: InjectionFinding[] = [];
  for (const m of text.matchAll(/[A-Za-z0-9+/]{16,}={0,2}/g)) {
    if (m.index === undefined || !looksEncoded(m[0]) || m[0].length > 4096) continue;
    let decoded: string;
    try {
      decoded = atob(m[0]);
    } catch {
      continue;
    }
    // require mostly-printable output to avoid noise from binary blobs
    if (!/^[\x09\x0a\x0d\x20-\x7e]{6,}$/.test(decoded)) continue;
    for (const df of collectFindings(decoded)) {
      if (df.id === "encoding-obfuscation" || present.has(df.id)) continue;
      present.add(df.id);
      out.push({
        ...df,
        severity: "high",
        confidence: 0.85,
        match: `decoded → ${df.match}`.slice(0, DISPLAY_MATCH_LEN),
        index: m.index,
        length: m[0].length,
      });
    }
  }
  return out;
}

/** Analyze untrusted text for prompt-injection patterns. Pure + synchronous. */
export function analyzePrompt(input: string): InjectionResult {
  const text = input ?? "";
  const findings = collectFindings(text);
  const present = new Set(findings.map((f) => f.id));

  // Evasion pass: re-scan a normalized copy (de-spaced, de-leeted, NFKC).
  const normalized = normalizeForDetection(text);
  if (normalized !== baseline(text)) {
    for (const nf of collectFindings(normalized)) {
      if (nf.id === "hidden-unicode" || present.has(nf.id)) continue;
      present.add(nf.id);
      findings.push({
        ...nf,
        match: `obfuscated → ${nf.match}`.slice(0, DISPLAY_MATCH_LEN),
        // index -1 signals "no precise span in the raw input" - the match was
        // found only in the normalized copy; UI must skip span highlighting.
        index: -1,
        length: 0,
      });
    }
  }

  // Decode base64 payloads and re-scan.
  findings.push(...decodeAndRescan(text, present));

  findings.sort((a, b) => a.index - b.index || b.confidence - a.confidence);
  const { score, verdict } = scoreFindings(findings);
  return { verdict, score, findings, inputLength: text.length };
}
