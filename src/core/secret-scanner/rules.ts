import type { Severity } from "./types";

export interface SecretRule {
  id: string;
  label: string;
  severity: Severity;
  /** Provider fingerprint. Must carry the global flag for matchAll. */
  regex: RegExp;
  remediation: string;
}

/**
 * High-precision provider fingerprints. Ordered most-specific first so the
 * overlap de-dup keeps the right label (e.g. Anthropic before generic OpenAI).
 */
export const SECRET_RULES: SecretRule[] = [
  {
    id: "private-key",
    label: "Private key (PEM)",
    severity: "critical",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g,
    remediation: "Remove the key from source and rotate the key pair now.",
  },
  {
    id: "aws-access-key-id",
    label: "AWS Access Key ID",
    severity: "critical",
    regex: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b/g,
    remediation: "Disable the key in IAM, rotate it, and review CloudTrail.",
  },
  {
    id: "anthropic-key",
    label: "Anthropic API key",
    severity: "critical",
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    remediation: "Revoke and rotate the key in the Anthropic Console.",
  },
  {
    id: "huggingface-token",
    label: "Hugging Face token",
    severity: "critical",
    regex: /\bhf_[A-Za-z0-9]{34,}\b/g,
    remediation: "Revoke the token in Hugging Face account settings.",
  },
  {
    id: "stripe-secret-key",
    label: "Stripe secret key (live)",
    severity: "critical",
    regex: /\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b/g,
    remediation: "Roll the key in the Stripe dashboard immediately.",
  },
  {
    id: "github-token",
    label: "GitHub token",
    severity: "critical",
    regex: /\bgh[posru]_[0-9A-Za-z]{36,}\b/g,
    remediation: "Revoke the token in GitHub settings and rotate.",
  },
  {
    id: "github-fine-grained",
    label: "GitHub fine-grained token",
    severity: "critical",
    regex: /\bgithub_pat_[0-9A-Za-z_]{60,}\b/g,
    remediation: "Revoke the token in GitHub settings and rotate.",
  },
  {
    id: "openai-key",
    label: "OpenAI API key",
    severity: "high",
    regex: /\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
    remediation: "Revoke and rotate the key in the OpenAI dashboard.",
  },
  {
    id: "google-api-key",
    label: "Google API key",
    severity: "high",
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    remediation: "Restrict or rotate the key in Google Cloud Console.",
  },
  {
    id: "slack-token",
    label: "Slack token",
    severity: "high",
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    remediation: "Revoke the token in the Slack admin console.",
  },
  {
    id: "gitlab-token",
    label: "GitLab PAT",
    severity: "high",
    regex: /\bglpat-[0-9A-Za-z_-]{20,}\b/g,
    remediation: "Revoke the token in GitLab access settings.",
  },
  {
    id: "sendgrid-key",
    label: "SendGrid API key",
    severity: "high",
    regex: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g,
    remediation: "Delete and recreate the key in SendGrid.",
  },
  {
    id: "npm-token",
    label: "npm access token",
    severity: "high",
    regex: /\bnpm_[0-9A-Za-z]{36}\b/g,
    remediation: "Revoke the token with `npm token revoke`.",
  },
  {
    id: "azure-storage-key",
    label: "Azure Storage account key",
    severity: "critical",
    regex: /AccountKey=[A-Za-z0-9+/]{64,}={0,2}/g,
    remediation: "Rotate the storage account key in the Azure portal.",
  },
  {
    id: "twilio-api-key",
    label: "Twilio API key",
    severity: "high",
    regex: /\bSK[0-9a-fA-F]{32}\b/g,
    remediation: "Delete the API key in the Twilio console.",
  },
  {
    id: "digitalocean-token",
    label: "DigitalOcean token",
    severity: "high",
    regex: /\bdop_v1_[a-f0-9]{64}\b/g,
    remediation: "Revoke the token in the DigitalOcean API settings.",
  },
  {
    id: "telegram-bot-token",
    label: "Telegram bot token",
    severity: "high",
    regex: /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g,
    remediation: "Revoke the token via @BotFather.",
  },
  {
    id: "db-connection-string",
    label: "Database URL with credentials",
    severity: "high",
    regex:
      /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/[^\s:/@]+:[^\s:/@]+@[^\s"'`]+/gi,
    remediation: "Move credentials to a secret manager; rotate the password.",
  },
  {
    id: "jwt",
    label: "JSON Web Token",
    severity: "medium",
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    remediation: "Treat as a bearer credential; confirm it is not long-lived.",
  },
  {
    id: "stripe-test-key",
    label: "Stripe secret key (test)",
    severity: "low",
    regex: /\b(?:sk|rk)_test_[0-9A-Za-z]{16,}\b/g,
    remediation: "Test key - still keep it out of version control.",
  },
];

/**
 * Key names that, paired with a high-entropy value, imply a secret.
 * Tolerates an optional closing quote on the key so JSON ("apiKey": "…"),
 * env (API_KEY=…) and YAML (api_key: …) all match.
 */
export const GENERIC_ASSIGNMENT =
  /(api[_-]?key|secret|token|password|passwd|pwd|access[_-]?key|client[_-]?secret|private[_-]?key|auth[_-]?token)["'`]?\s*[:=]\s*["'`]?([A-Za-z0-9+/=_\-.]{16,})["'`]?/gi;
