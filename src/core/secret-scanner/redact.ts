import { scanSecrets } from "./index";
import type { SecretFinding } from "./types";

/**
 * Replace every detected secret with a typed placeholder.
 *
 * `mask()` keeps a few characters so a human can recognise which key leaked;
 * that is right for a finding list and wrong for text that is about to be sent
 * onward. A prompt that goes to a model after sanitising must carry nothing
 * of the original value, so the whole span is replaced by `[REDACTED_<KIND>]`.
 */

export type RedactionKind =
  | "PRIVATE_KEY"
  | "API_KEY"
  | "TOKEN"
  | "JWT"
  | "CONNECTION_STRING"
  | "SECRET";

/** What a placeholder says about the thing it replaced. Deliberately coarse. */
export function redactionKind(ruleId: string): RedactionKind {
  switch (ruleId) {
    case "private-key":
      return "PRIVATE_KEY";
    case "jwt":
      return "JWT";
    case "db-connection-string":
      return "CONNECTION_STRING";
    case "generic-secret":
      return "SECRET";
    case "github-token":
    case "github-fine-grained":
    case "gitlab-token":
    case "npm-token":
    case "slack-token":
    case "huggingface-token":
    case "digitalocean-token":
    case "telegram-bot-token":
      return "TOKEN";
    default:
      return "API_KEY";
  }
}

export function placeholder(kind: RedactionKind): string {
  return `[REDACTED_${kind}]`;
}

export interface Redaction {
  /** The finding that was replaced. Its `masked` value is the only trace kept. */
  finding: SecretFinding;
  kind: RedactionKind;
}

export interface RedactSecretsResult {
  /** The input with every secret span replaced. Equal to the input when nothing was found. */
  text: string;
  redactions: Redaction[];
}

/**
 * Pure and synchronous, like the scanner. Spans are replaced from the end so
 * earlier offsets stay valid while later ones are rewritten.
 */
export function redactSecrets(input: string): RedactSecretsResult {
  const text = input ?? "";
  const { findings } = scanSecrets(text);
  if (findings.length === 0) return { text, redactions: [] };

  let out = text;
  const redactions: Redaction[] = [];
  for (const finding of [...findings].sort((a, b) => b.index - a.index)) {
    const kind = redactionKind(finding.id);
    out = out.slice(0, finding.index) + placeholder(kind) + out.slice(finding.index + finding.length);
    redactions.push({ finding, kind });
  }
  redactions.reverse();
  return { text: out, redactions };
}
