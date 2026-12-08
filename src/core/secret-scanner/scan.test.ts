import { describe, it, expect } from "vitest";
import { scanSecrets, mask, shannonEntropy } from "./index";

// NOTE: every value below is a deliberately FAKE / documentation-example token.
// None is a real credential. The AWS id is AWS's own public docs example.

describe("scanSecrets - provider fingerprints", () => {
  const cases: Array<{ name: string; input: string; id: string; severity: string }> = [
    {
      name: "AWS access key id",
      input: 'aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"',
      id: "aws-access-key-id",
      severity: "critical",
    },
    {
      name: "Anthropic key",
      input: 'ANTHROPIC_API_KEY="sk-ant-api03-FAKE0000000000000000000000aa"',
      id: "anthropic-key",
      severity: "critical",
    },
    {
      name: "OpenAI key",
      input: 'OPENAI_API_KEY=sk-proj-FAKEfake1234567890abcdEFGH',
      id: "openai-key",
      severity: "high",
    },
    {
      name: "Stripe live key",
      input: "STRIPE=sk_live_FAKE0000000000abcdEFGH",
      id: "stripe-secret-key",
      severity: "critical",
    },
    {
      name: "GitHub token",
      input: "token: ghp_FAKEfake0123456789abcdefghij0123456789",
      id: "github-token",
      severity: "critical",
    },
    {
      name: "Google API key",
      input: "key=AIzaSyFAKE00000000000000000000000000000",
      id: "google-api-key",
      severity: "high",
    },
    {
      name: "JWT",
      input:
        "auth: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.FAKEsignature000000",
      id: "jwt",
      severity: "medium",
    },
    {
      name: "DB connection string",
      input:
        "DATABASE_URL=postgres://app_user:s3cr3tP4ssXYZ@db.internal.example.com:5432/appdb",
      id: "db-connection-string",
      severity: "high",
    },
    {
      name: "PEM private key",
      input: "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n",
      id: "private-key",
      severity: "critical",
    },
  ];

  for (const c of cases) {
    it(c.name, () => {
      const r = scanSecrets(c.input);
      const f = r.findings.find((x) => x.id === c.id);
      expect(f, `expected a ${c.id} finding`).toBeDefined();
      expect(f?.severity).toBe(c.severity);
      expect(f?.confidence).toBe("verified");
      // never leak the raw secret
      expect(f?.masked).toContain("•");
    });
  }
});

describe("scanSecrets - entropy heuristic", () => {
  it("flags a high-entropy assigned secret", () => {
    const r = scanSecrets('const API_KEY = "kP9xQ2mL7vR4tB8nW1cZ";');
    const f = r.findings.find((x) => x.id === "generic-secret");
    expect(f).toBeDefined();
    expect(f?.confidence).toBe("heuristic");
  });

  it("ignores low-entropy placeholders", () => {
    const r = scanSecrets('password = "aaaaaaaaaaaaaaaaaa"');
    expect(r.findings).toHaveLength(0);
  });
});

describe("scanSecrets - overlap & dedup", () => {
  it("labels sk-ant- as Anthropic, not OpenAI, and once", () => {
    const r = scanSecrets("KEY=sk-ant-api03-FAKE0000000000000000000000aa");
    const anth = r.findings.filter((f) => f.id === "anthropic-key");
    const oai = r.findings.filter((f) => f.id === "openai-key");
    expect(anth).toHaveLength(1);
    expect(oai).toHaveLength(0);
  });
});

describe("scanSecrets - location & cleanliness", () => {
  it("reports the correct line number", () => {
    const input = ["// config", "const x = 1;", "const KEY = AIzaSyFAKE00000000000000000000000000000;"].join("\n");
    const r = scanSecrets(input);
    const f = r.findings.find((x) => x.id === "google-api-key");
    expect(f?.line).toBe(3);
  });

  it("clean code yields no findings", () => {
    const input = [
      "function add(a, b) {",
      "  return a + b; // helper",
      "}",
      'const HOST = "localhost";',
      "const PORT = 3000;",
    ].join("\n");
    const r = scanSecrets(input);
    expect(r.findings).toHaveLength(0);
  });

  it("empty input is clean", () => {
    const r = scanSecrets("");
    expect(r.findings).toHaveLength(0);
    expect(r.lineCount).toBe(1);
  });
});

describe("helpers", () => {
  it("mask never returns the raw value for long secrets", () => {
    const raw = "AKIAIOSFODNN7EXAMPLE";
    const m = mask(raw);
    expect(m).not.toBe(raw);
    expect(m.startsWith("AKIA")).toBe(true);
    expect(m.endsWith("MPLE")).toBe(true);
    expect(m).toContain("•");
  });

  it("entropy ranks random higher than repetitive", () => {
    expect(shannonEntropy("kP9xQ2mL7vR4tB8nW1cZ")).toBeGreaterThan(
      shannonEntropy("aaaaaaaaaaaaaaaa"),
    );
  });

  it("masks short tokens conservatively (first2 + last1)", () => {
    const m = mask("abcdefghijkl");
    expect(m).not.toBe("abcdefghijkl");
    expect(m.startsWith("ab")).toBe(true);
    expect(m.endsWith("l")).toBe(true);
    expect(m).toContain("•");
  });
});

describe("scanSecrets - additional high-value providers (fake fixtures)", () => {
  const cases: Array<{ name: string; input: string; id: string; severity: string }> = [
    {
      name: "Hugging Face token",
      input: "HF_TOKEN=hf_FAKEfake0123456789abcdefghijklmnopqrstuv",
      id: "huggingface-token",
      severity: "critical",
    },
    {
      name: "Azure storage key",
      input: `AccountKey=${"A".repeat(86)}==`,
      id: "azure-storage-key",
      severity: "critical",
    },
    {
      name: "Twilio API key",
      input: `TWILIO_API_KEY=${"SK" + "0123456789abcdef".repeat(2)}`,
      id: "twilio-api-key",
      severity: "high",
    },
    {
      name: "DigitalOcean token",
      input: `DO=${"dop_v1_" + "0123456789abcdef".repeat(4)}`,
      id: "digitalocean-token",
      severity: "high",
    },
    {
      name: "Telegram bot token",
      input: "BOT=1234567890:FAKEfake0123456789ABCDEFGHIJKLMNOPQ",
      id: "telegram-bot-token",
      severity: "high",
    },
  ];

  for (const c of cases) {
    it(c.name, () => {
      const r = scanSecrets(c.input);
      const f = r.findings.find((x) => x.id === c.id);
      expect(f, `expected a ${c.id} finding`).toBeDefined();
      expect(f?.severity).toBe(c.severity);
      expect(f?.masked).toContain("•");
    });
  }

  it("catches a secret in JSON key:value form", () => {
    const r = scanSecrets('{ "apiKey": "kP9xQ2mL7vR4tB8nW1cZ" }');
    expect(r.findings.some((x) => x.id === "generic-secret")).toBe(true);
  });
});
