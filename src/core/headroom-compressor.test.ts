import { describe, it, expect } from "vitest";
import {
  compressContextWithHeadroom,
  buildBifrostGatewayHeaders,
  estimateTokenCount,
} from "./headroom-compressor";

describe("headroom-compressor & bifrost-gateway", () => {
  it("leaves short inputs untouched", () => {
    const shortText = "INFO boot ok\nFATAL disk full";
    const res = compressContextWithHeadroom(shortText);
    expect(res.wasCompressed).toBe(false);
    expect(res.compressedText).toBe(shortText);
    expect(res.tokensSaved).toBe(0);
  });

  it("compresses repetitive logs while preserving FATAL and ERROR lines", () => {
    const routine = Array.from({ length: 200 }, (_, i) => `INFO step ${i} processed normal request ok`);
    routine[85] = "FATAL database connection pool exhausted on node-3";
    routine[140] = "SECURITY_ALERT unauthorized token access blocked";
    const bigLog = routine.join("\n");

    const res = compressContextWithHeadroom(bigLog);
    expect(res.wasCompressed).toBe(true);
    expect(res.tokensAfter).toBeLessThan(res.tokensBefore);
    expect(res.tokensSaved).toBeGreaterThan(500);
    expect(res.preservedAlertLines).toBe(2);
    expect(res.compressedText).toContain("FATAL database connection pool exhausted");
    expect(res.compressedText).toContain("SECURITY_ALERT unauthorized token access blocked");
  });

  it("builds valid Bifrost Gateway headers", () => {
    const headers = buildBifrostGatewayHeaders({
      virtualKeyId: "vk_sentinel_prod",
      primaryModel: "anthropic/claude-sonnet-4",
      fallbackModels: ["openai/gpt-4o", "google/gemini-2.5-pro"],
      enableSemanticCache: true,
      maxBudgetUsd: 25,
    });
    expect(headers["x-bf-vk"]).toBe("vk_sentinel_prod");
    expect(headers["x-bf-fallbacks"]).toBe("openai/gpt-4o,google/gemini-2.5-pro");
    expect(headers["x-bf-budget-usd"]).toBe("25.00");
    expect(estimateTokenCount("abcd1234")).toBe(2);
  });
});
