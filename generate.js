import EFF from "./data/eff-words.js";

/** Fair random number below max. "random % max" would prefer small numbers, so values in the uneven rest are thrown away. */
export function below(max, random = (a) => crypto.getRandomValues(a)) {
  const limit = Math.floor(2 ** 32 / max) * max;
  const a = new Uint32Array(1);
  do random(a);
  while (a[0] >= limit);
  return a[0] % max;
}

export function passphrase({ words = 5, separator = "-", capitals = false, number = false } = {}, random) {
  const list = Array.from({ length: words }, () => EFF[below(EFF.length, random)]).map((w) => (capitals ? w[0].toUpperCase() + w.slice(1) : w));
  if (number) list[below(words, random)] += below(10, random);
  const bits = words * Math.log2(EFF.length) + (number ? Math.log2(10 * words) : 0);
  return { text: list.join(separator), bits };
}

const SETS = { lower: "abcdefghijkmnopqrstuvwxyz", upper: "ABCDEFGHJKLMNPQRSTUVWXYZ", digits: "23456789", symbols: "!#$%&*+-=?@_" }; // without l, I, O, 0 and 1

export function randomPassword({ length = 16, symbols = true } = {}, random) {
  const sets = [SETS.lower, SETS.upper, SETS.digits, ...(symbols ? [SETS.symbols] : [])];
  const all = sets.join("");
  // draw again until every kind is in, this keeps all valid passwords equally likely
  for (;;) {
    const text = Array.from({ length }, () => all[below(all.length, random)]).join("");
    if (length < sets.length || sets.every((s) => [...text].some((c) => s.includes(c)))) return { text, bits: length * Math.log2(all.length) };
  }
}
