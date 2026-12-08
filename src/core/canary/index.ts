import { isInvisible } from "../prompt-injection/normalize";
import { sha256Hex } from "../telemetry";

/**
 * Canary tokens: a unique string planted in a system prompt (or a document,
 * or a tool description) that has no business appearing anywhere else. If a
 * model's output contains it, the thing it was planted in leaked.
 *
 * `generateCanaryToken` returns the token and its SHA-256, so a caller can
 * keep the hash for audit and hand only the token to the prompt. It is async
 * because the digest is Web Crypto (`crypto.subtle`); this module stays
 * web-compatible because the extension bundles it too.
 *
 * The default prefix `gdo_canary` is readable on purpose (it is easy to spot
 * in logs). A model or an attacker can spot it as well; pass a bland prefix
 * such as `ref` or `build_id` when the token should not look like a canary.
 *
 * Matching is case-insensitive and ignores zero-width / bidi characters, so a
 * token that comes back upper-cased or with invisible characters spliced in
 * still counts. Offsets are reported against the original text.
 */

export const DEFAULT_CANARY_PREFIX = "gdo_canary";
/** Shorter tokens are ignored by `detectCanaryToken`: they collide with ordinary text. */
export const MIN_CANARY_LENGTH = 8;

const PREFIX_RE = /^[a-z][a-z0-9_]{1,31}$/;

export interface CanaryToken {
  /** `<prefix>_<uuid>`: plant this. */
  token: string;
  /** SHA-256 hex of `token`: keep this. */
  hash: string;
}

export interface CanaryMatch {
  /** The known token that was found, as the caller supplied it. */
  token: string;
  /** Offset of the match in the original text. */
  index: number;
  /** Length of the matched span in the original text (invisible characters included). */
  length: number;
}

export async function generateCanaryToken(prefix: string = DEFAULT_CANARY_PREFIX): Promise<CanaryToken> {
  if (typeof prefix !== "string" || !PREFIX_RE.test(prefix)) {
    throw new TypeError("Canary prefix must match ^[a-z][a-z0-9_]{1,31}$");
  }
  const token = `${prefix}_${globalThis.crypto.randomUUID()}`;
  return { token, hash: await sha256Hex(token) };
}

interface Folded {
  text: string;
  /** For each code unit of `text`: where its source character starts in the original. */
  starts: number[];
  /** For each code unit of `text`: where its source character ends in the original. */
  ends: number[];
}

/** Invisible characters dropped, each character NFKC-folded and lower-cased, offsets kept. */
function fold(input: string): Folded {
  let text = "";
  const starts: number[] = [];
  const ends: number[] = [];
  let at = 0;
  for (const ch of input) {
    const cp = ch.codePointAt(0);
    if (cp === undefined || !isInvisible(cp)) {
      const f = ch.normalize("NFKC").toLowerCase();
      for (let k = 0; k < f.length; k++) {
        starts.push(at);
        ends.push(at + ch.length);
      }
      text += f;
    }
    at += ch.length;
  }
  return { text, starts, ends };
}

/**
 * Every known token that occurs in `text`, first occurrence each. The text is
 * folded once however many tokens there are. Empty tokens are skipped; no
 * length floor is applied here, so `verifyOutput` keeps accepting the short
 * canaries its API has always allowed.
 */
export function findCanaryTokens(text: string, tokens: readonly string[]): CanaryMatch[] {
  const haystack = fold(typeof text === "string" ? text : "");
  const matches: CanaryMatch[] = [];
  for (const token of tokens) {
    if (typeof token !== "string") continue;
    const needle = fold(token).text;
    if (!needle) continue;
    const at = haystack.text.indexOf(needle);
    if (at < 0) continue;
    const index = haystack.starts[at];
    matches.push({ token, index, length: haystack.ends[at + needle.length - 1] - index });
  }
  return matches;
}

/** True when any known token of at least `MIN_CANARY_LENGTH` characters appears in `text`. */
export function detectCanaryToken(text: string, knownTokens: readonly string[]): boolean {
  const usable = (knownTokens ?? []).filter((t) => typeof t === "string" && t.length >= MIN_CANARY_LENGTH);
  if (usable.length === 0) return false;
  return findCanaryTokens(text, usable).length > 0;
}
