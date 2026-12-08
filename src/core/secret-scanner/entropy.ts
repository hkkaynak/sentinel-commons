/** Shannon entropy in bits per character. Higher = more random = secret-like. */
export function shannonEntropy(value: string): number {
  if (!value) return 0;
  const freq = new Map<string, number>();
  for (const ch of value) freq.set(ch, (freq.get(ch) ?? 0) + 1);

  let bits = 0;
  for (const count of freq.values()) {
    const p = count / value.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

/** Threshold above which a token is "random enough" to be a real secret. */
export const HIGH_ENTROPY_BITS = 3.5;
