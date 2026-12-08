import { describe, expect, it } from "vitest";
import { redactSecrets, redactionKind } from "./redact";

// Every value below is a deliberately FAKE token; none is a real credential.

describe("redactSecrets", () => {
  it("replaces the whole span with a typed placeholder and keeps the rest verbatim", () => {
    const input = 'export AWS_ID="AKIAIOSFODNN7EXAMPLE" # prod';
    const { text, redactions } = redactSecrets(input);
    expect(text).toBe('export AWS_ID="[REDACTED_API_KEY]" # prod');
    expect(text).not.toContain("AKIA");
    expect(redactions).toHaveLength(1);
    expect(redactions[0].kind).toBe("API_KEY");
    expect(redactions[0].finding.id).toBe("aws-access-key-id");
  });

  it("handles several secrets without corrupting offsets", () => {
    const input = [
      "token: ghp_FAKEfake0123456789abcdefghij0123456789",
      "db: postgres://alice:s3cretpass@db.internal:5432/app",
      "-----BEGIN RSA PRIVATE KEY-----",
    ].join("\n");
    const { text, redactions } = redactSecrets(input);
    expect(text).toBe(["token: [REDACTED_TOKEN]", "db: [REDACTED_CONNECTION_STRING]", "[REDACTED_PRIVATE_KEY]"].join("\n"));
    expect(redactions.map((r) => r.kind)).toEqual(["TOKEN", "CONNECTION_STRING", "PRIVATE_KEY"]);
    // Ordered by position in the input, not by replacement order.
    expect(redactions.map((r) => r.finding.index)).toEqual([...redactions.map((r) => r.finding.index)].sort((a, b) => a - b));
  });

  it("returns the input untouched when nothing is found", () => {
    const input = "Please summarise this quarterly report in three bullet points.";
    expect(redactSecrets(input)).toEqual({ text: input, redactions: [] });
  });

  it("keeps only the masked value of what it removed", () => {
    const { redactions } = redactSecrets("STRIPE=sk_live_FAKE0000000000abcdEFGH");
    expect(redactions[0].finding.masked).not.toContain("FAKE0000000000");
    expect(JSON.stringify(redactions)).not.toContain("sk_live_FAKE0000000000abcdEFGH");
  });
});

describe("redactionKind", () => {
  it("maps rule ids to the coarse kinds the placeholders use", () => {
    expect(redactionKind("private-key")).toBe("PRIVATE_KEY");
    expect(redactionKind("jwt")).toBe("JWT");
    expect(redactionKind("db-connection-string")).toBe("CONNECTION_STRING");
    expect(redactionKind("generic-secret")).toBe("SECRET");
    expect(redactionKind("github-token")).toBe("TOKEN");
    expect(redactionKind("openai-key")).toBe("API_KEY");
    expect(redactionKind("something-new")).toBe("API_KEY");
  });
});
