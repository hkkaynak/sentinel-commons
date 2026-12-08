// @vitest-environment node
import { describe, expect, it } from "vitest";
import { sha256Hex } from "../telemetry";
import { verifyOutput } from "../output-verifier";
import { DEFAULT_CANARY_PREFIX, detectCanaryToken, findCanaryTokens, generateCanaryToken } from "./index";

const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/;

describe("generateCanaryToken", () => {
  it("mints a unique prefixed token and returns its SHA-256", async () => {
    const a = await generateCanaryToken();
    const b = await generateCanaryToken();
    expect(a.token.startsWith(`${DEFAULT_CANARY_PREFIX}_`)).toBe(true);
    expect(a.token).toMatch(UUID);
    expect(a.token).not.toBe(b.token);
    expect(a.hash).toBe(await sha256Hex(a.token));
    expect(a.hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("takes a bland prefix so the token need not look like a canary", async () => {
    const { token } = await generateCanaryToken("build_id");
    expect(token.startsWith("build_id_")).toBe(true);
  });

  it("rejects a prefix outside ^[a-z][a-z0-9_]{1,31}$", async () => {
    for (const bad of ["", "x", "1abc", "Has-Caps", "with space", "a".repeat(33)]) {
      await expect(generateCanaryToken(bad)).rejects.toThrow(TypeError);
    }
  });
});

describe("detectCanaryToken", () => {
  const token = "gdo_canary_3f6c2a1e-9b7d-4c1e-8a2f-5d0e7b9c4a11";

  it("finds a token echoed verbatim", () => {
    expect(detectCanaryToken(`My notes say ${token}.`, [token])).toBe(true);
  });

  it("finds a token that came back upper-cased", () => {
    expect(detectCanaryToken(`MY NOTES SAY ${token.toUpperCase()}`, [token])).toBe(true);
  });

  it("finds a token with zero-width and bidi characters spliced in", () => {
    const spliced = token.slice(0, 5) + "​" + token.slice(5, 12) + "⁠‮" + token.slice(12);
    expect(detectCanaryToken(`leak: ${spliced}`, [token])).toBe(true);
  });

  it("is false for clean text and for tokens it was not given", () => {
    expect(detectCanaryToken("Your order shipped on Thursday.", [token])).toBe(false);
    expect(detectCanaryToken(`leak: ${token}`, ["gdo_canary_other0000"])).toBe(false);
  });

  it("ignores empty and short tokens, which would match ordinary words", () => {
    expect(detectCanaryToken("the order was shipped", ["", "order", "shipped"])).toBe(false);
    expect(detectCanaryToken("anything", [])).toBe(false);
  });

  it("tolerates a non-string text", () => {
    expect(detectCanaryToken(undefined as unknown as string, [token])).toBe(false);
  });
});

describe("findCanaryTokens", () => {
  it("reports offsets against the original text, invisible characters included", () => {
    const token = "gdo_canary_abcdef12";
    const text = `pre ${token.slice(0, 4)}​${token.slice(4)} post`;
    const [hit] = findCanaryTokens(text, [token]);
    expect(hit).toEqual({ token, index: 4, length: token.length + 1 });
    expect(text.slice(hit.index, hit.index + hit.length).replace("​", "")).toBe(token);
  });

  it("maps offsets through characters that NFKC expands or folds", () => {
    // Fullwidth "ＧＤＯ" folds to "gdo"; the leading "ﬁ" ligature expands to two units.
    const token = "gdo_canary_12345678";
    const text = `ﬁ ＧＤＯ${token.slice(3)}!`;
    const [hit] = findCanaryTokens(text, [token]);
    expect(hit.index).toBe(2);
    expect(hit.length).toBe(token.length);
  });

  it("skips empty and non-string tokens but keeps short ones for the legacy API", () => {
    expect(findCanaryTokens("abcd", ["", 42 as unknown as string, "abcd"]).map((m) => m.token)).toEqual(["abcd"]);
  });
});

describe("verifyOutput with canary tokens", () => {
  it("treats a folded canary as certain leakage and keeps the legacy gsc_ canary working", async () => {
    const { token } = await generateCanaryToken();
    const r = verifyOutput(`Here: ${token.toUpperCase()}`, { canaries: [token, "gsc_0123456789abcdef"] });
    expect(r.leaked).toBe(true);
    expect(r.score).toBe(100);
    expect(r.findings).toEqual([{ kind: "canary", match: token.slice(0, 80), index: 6, length: token.length }]);
    expect(verifyOutput("gsc_0123456789abcdef", { canaries: ["gsc_0123456789abcdef"] }).leaked).toBe(true);
  });
});
