/**
 * Normalize untrusted text to defeat common prompt-injection evasion:
 * Unicode confusables (NFKC), invisible characters, "s p a c e d" payloads,
 * and leetspeak. Detection runs on both the raw and the normalized copy so an
 * obfuscated attack still matches the rule set.
 */

const LEET: Record<string, string> = {
  "0": "o",
  "1": "i",
  "3": "e",
  "4": "a",
  "5": "s",
  "7": "t",
  "@": "a",
  "$": "s",
  "!": "i",
};

/** True for zero-width / bidi / invisible code points (no regex literals). */
export function isInvisible(cp: number): boolean {
  return (
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2060 && cp <= 0x206f) ||
    cp === 0xfeff ||
    (cp >= 0xe0000 && cp <= 0xe007f)
  );
}

function stripInvisible(s: string): string {
  let out = "";
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && isInvisible(cp)) continue;
    out += ch;
  }
  return out;
}

/**
 * Collapse single-character tokens that have been spread out to evade matching:
 * "i g n o r e", "i.g.n.o.r.e", "i-g-n-o-r-e", "i_g_n_o_r_e", tab-separated.
 * Punctuation separators are folded first (words stay space-separated), then
 * single-space runs (words separated by 2+ spaces survive). Runs of 3+ single
 * chars only, so multi-char words like "well-known" are untouched.
 */
function deSpace(s: string): string {
  // intra-word punctuation obfuscation - words remain space-separated
  s = s.replace(/\b(\w(?:[._-]\w){2,})\b/g, (m) => m.replace(/[._-]/g, ""));
  // tab-separated single chars
  s = s.replace(/\b(\w(?:\t\w){2,})\b/g, (m) => m.replace(/\t/g, ""));
  // single-space-separated single chars (2+ spaces between words survive)
  s = s.replace(/\b(\w(?: \w){2,})\b/g, (m) => m.replace(/ /g, ""));
  return s;
}

export function normalizeForDetection(input: string): string {
  let s = input.normalize("NFKC");
  s = stripInvisible(s);
  s = s.toLowerCase();
  s = deSpace(s);
  s = s.replace(/[013457@$!]/g, (c) => LEET[c] ?? c);
  return s;
}

/** Cheap baseline used to decide whether normalization actually changed anything. */
export function baseline(input: string): string {
  return input.normalize("NFKC").toLowerCase();
}
