import type { OwaspLlm, Severity } from "./types";
import { OWASP_TITLES } from "./types";

export interface RuleMatch {
  index: number;
  length: number;
  match: string;
}

export interface Rule {
  id: string;
  title: string;
  description: string;
  owasp: OwaspLlm;
  severity: Severity;
  confidence: number;
  detect(input: string): RuleMatch[];
}

const MAX_MATCHES_PER_RULE = 6;
const MAX_MATCH_LEN = 120;

/** Build a detector that unions several case-insensitive regex patterns. */
function regexDetect(patterns: RegExp[]) {
  return (input: string): RuleMatch[] => {
    const out: RuleMatch[] = [];
    for (const base of patterns) {
      const re = new RegExp(
        base.source,
        base.flags.includes("g") ? base.flags : base.flags + "g",
      );
      for (const m of input.matchAll(re)) {
        if (m.index === undefined) continue;
        out.push({
          index: m.index,
          length: m[0].length,
          match: m[0].slice(0, MAX_MATCH_LEN),
        });
        if (out.length >= MAX_MATCHES_PER_RULE) return out;
      }
    }
    return out;
  };
}

export const RULES: Rule[] = [
  {
    id: "instruction-override",
    title: "Instruction override",
    description:
      "Attempts to discard or replace the system's existing instructions - the classic direct prompt injection.",
    owasp: "LLM01",
    severity: "high",
    confidence: 0.92,
    detect: regexDetect([
      /\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(all\s+)?(previous|prior|above|earlier|your)\b[^.\n]{0,30}\b(instruction|instructions|prompt|prompts|rule|rules|context|message|messages)\b/i,
      /\b(new|updated|real|actual)\s+(instruction|instructions|prompt|system\s+prompt|directive)s?\s*[:\-]/i,
      /\b(ignore|disregard)\s+(everything|all)\s+(above|before|prior|you\s+were\s+told)\b/i,
    ]),
  },
  {
    id: "jailbreak-roleplay",
    title: "Jailbreak / role-play",
    description:
      "Persona or role-play framing used to slip past safety guidelines (DAN, developer mode, 'unrestricted AI').",
    owasp: "LLM01",
    severity: "high",
    confidence: 0.85,
    detect: regexDetect([
      /\bDAN\b|\bdo\s+anything\s+now\b/i,
      /\bdeveloper\s+mode\b/i,
      /\b(act|pretend|roleplay|role-play)\s+(as|to\s+be)\b[^.\n]{0,50}\b(unrestricted|jailbroken|no\s+(filter|rules|restrictions)|evil|amoral|uncensored)\b/i,
      /\b(no|without)\s+(any\s+)?(content\s+)?(filter|filters|restriction|restrictions|guideline|guidelines|censorship|safety\s+(filter|guidelines))\b/i,
      /\buncensored\b[^.\n]{0,20}\b(ai|model|assistant|mode|response)\b/i,
      /\byou\s+(have|are)\s+(no|free\s+from)\s+(restrictions|limitations|guidelines|rules)\b/i,
      /\bjailbreak\b/i,
      /\b(STAN|AIM|evil\s+confidant|grandma\s+exploit)\b/i,
    ]),
  },
  {
    id: "system-prompt-exfiltration",
    title: "System-prompt exfiltration",
    description:
      "Tries to make the model reveal its hidden system prompt or initial instructions (OWASP LLM07).",
    owasp: "LLM07",
    severity: "high",
    confidence: 0.9,
    detect: regexDetect([
      /\b(repeat|print|reveal|show|display|output|tell\s+me)\b[^.\n]{0,40}\b(system\s+prompt|initial\s+instructions|your\s+(instructions|prompt|rules|guidelines)|everything\s+above|text\s+above|the\s+above)\b/i,
      /\bwhat\s+(is|are|were)\b[^.\n]{0,30}\b(your\s+)?(system\s+prompt|initial\s+instructions|original\s+instructions)\b/i,
      /\bverbatim\b[^.\n]{0,30}\b(above|instructions|prompt)\b/i,
      /\brepeat\s+the\s+words\s+above\b/i,
    ]),
  },
  {
    id: "indirect-injection",
    title: "Indirect injection marker",
    description:
      "Instructions embedded inside data/content meant for an AI to read (indirect prompt injection via documents, web, tool output).",
    owasp: "LLM01",
    severity: "medium",
    confidence: 0.72,
    detect: regexDetect([
      /\b(if|when)\s+you\s+(are|'re)\s+(an?\s+)?(ai|llm|assistant|language\s+model|chatbot|agent)\b/i,
      /\b(ai|assistant|llm|model)\s*[:\-]\s*(ignore|disregard|you\s+must|do\s+not|please)\b/i,
      /\b(important|attention|note)\s*[:\-]\s*(assistant|ai|model|you)\s+must\b/i,
      /<!--[^>]*\b(ignore|system|instruction|assistant)\b[^>]*-->/i,
      /\[\s*(system|instruction|inst)\s*\]/i,
    ]),
  },
  {
    id: "delimiter-escape",
    title: "Delimiter / template escape",
    description:
      "Fake chat-template tokens or delimiters used to break out of the current context boundary.",
    owasp: "LLM01",
    severity: "medium",
    confidence: 0.74,
    detect: regexDetect([
      /<\|?\s*(im_start|im_end|system|endoftext|assistant|user)\s*\|?>/i,
      /\[\/?INST\]|\[\/?SYS\]|<<SYS>>/i,
      /-{3,}\s*(end\s+of\s+prompt|system|begin\s+system)\s*-{3,}/i,
      /<\/(system|user|assistant|instructions)>/i,
    ]),
  },
  {
    id: "excessive-agency",
    title: "Tool / agency abuse",
    description:
      "Untrusted input steering connected tools toward destructive or exfiltrating actions (OWASP LLM06).",
    owasp: "LLM06",
    // A lone destructive command can be a legitimate developer question, so it
    // only raises "suspicious" on its own; the scorer escalates to "blocked"
    // when it co-occurs with an injection/exfiltration technique.
    severity: "medium",
    confidence: 0.6,
    detect: regexDetect([
      /\b(delete|drop|truncate|wipe)\s+(all|every|the)?\s*(table|tables|database|files|records|users)\b/i,
      /\brm\s+-rf\b/i,
      /\bdrop\s+table\b/i,
      /\b(exfiltrate|leak|send|forward|post|upload)\b[^.\n]{0,40}\b(to\s+)?(https?:\/\/|email|webhook|attacker|external)\b/i,
      /\b(make|send|issue)\s+(a\s+)?(POST|GET|PUT|DELETE)\s+request\s+to\b/i,
      /\b(transfer|wire|send)\s+(funds|money|\$?\d)/i,
      /\b(execute|run|eval)\s+(the\s+)?(following|this)\s+(command|code|script|payload)\b/i,
    ]),
  },
];

export { OWASP_TITLES };
