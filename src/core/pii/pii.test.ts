import { describe, expect, it } from "vitest";
import { ibanValid, luhnValid, redactPii, scanPii, tcknValid } from "./index";

// Test numbers only: the card is the classic Visa test PAN, the IBAN is the
// published example for Turkey's format, the TCKN is a checksum-valid dummy.

describe("checksums", () => {
  it("luhn accepts a valid PAN and rejects a digit off", () => {
    expect(luhnValid("4111 1111 1111 1111")).toBe(true);
    expect(luhnValid("4111 1111 1111 1112")).toBe(false);
    expect(luhnValid("123")).toBe(false);
  });

  it("iban mod-97 accepts a valid IBAN and rejects a corrupted one", () => {
    expect(ibanValid("TR33 0006 1005 1978 6457 8413 26")).toBe(true);
    expect(ibanValid("GB82 WEST 1234 5698 7654 32")).toBe(true);
    expect(ibanValid("TR33 0006 1005 1978 6457 8413 27")).toBe(false);
  });

  it("tckn accepts a checksum-valid id and rejects a random 11-digit run", () => {
    expect(tcknValid("10000000146")).toBe(true);
    expect(tcknValid("12345678901")).toBe(false);
    expect(tcknValid("01234567890")).toBe(false);
  });
});

describe("scanPii", () => {
  it("finds an email and masks the local part", () => {
    const { findings } = scanPii("contact: ayse.yilmaz@example.com today");
    expect(findings).toHaveLength(1);
    expect(findings[0].kind).toBe("EMAIL");
    expect(findings[0].masked).toBe("a••••••••@example.com");
  });

  it("finds a payment card only when Luhn passes, and keeps only the last four", () => {
    const hit = scanPii("card 4111 1111 1111 1111 exp 12/29");
    expect(hit.findings.map((f) => f.kind)).toEqual(["CARD"]);
    expect(hit.findings[0].masked).toBe("••••••••••••1111");
    const miss = scanPii("card 4111 1111 1111 1112");
    expect(miss.findings.filter((f) => f.kind === "CARD")).toHaveLength(0);
  });

  it("finds an IBAN and a TCKN by checksum", () => {
    const { findings } = scanPii("IBAN TR33 0006 1005 1978 6457 8413 26, TCKN 10000000146");
    expect(findings.map((f) => f.kind)).toEqual(["IBAN", "TCKN"]);
    expect(findings[0].masked.startsWith("TR33")).toBe(true);
    expect(findings[0].masked).not.toContain("1978");
  });

  it("finds E.164 and Turkish national phone numbers", () => {
    const { findings } = scanPii("call +90 532 123 45 67 or 0532 123 45 67");
    expect(findings.map((f) => f.kind)).toEqual(["PHONE", "PHONE"]);
    expect(findings[0].masked.endsWith("4567")).toBe(true);
  });

  it("does not flag a card-length run of digits that fails Luhn as a phone", () => {
    const { findings } = scanPii("order id 1234567890123456");
    expect(findings).toHaveLength(0);
  });

  it("leaves ordinary text alone", () => {
    expect(scanPii("Write a haiku about autumn in Istanbul.").findings).toEqual([]);
  });
});

describe("redactPii", () => {
  it("replaces each span with a typed placeholder", () => {
    const { text, findings } = redactPii("mail ayse@example.com, card 4111 1111 1111 1111");
    expect(text).toBe("mail [REDACTED_EMAIL], card [REDACTED_CARD]");
    expect(findings).toHaveLength(2);
  });

  it("returns the input untouched when nothing is found", () => {
    const input = "nothing personal here";
    expect(redactPii(input)).toEqual({ text: input, findings: [] });
  });
});
