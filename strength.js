// How many guesses does a clever attacker need? The password is cut into the cheapest pattern pieces
// (known passwords, words, names, keyboard rows, dates, repeats). The rest counts as random characters.
import COMMON from "./data/common-passwords.js";
import EFF from "./data/eff-words.js";
import WORDS from "./data/words.js";

const rank = (list) => new Map(list.map((w, i) => [w, i + 1]));
const DICTS = [
  ["common password", rank(COMMON)],
  ["word", rank(WORDS)],
  // EFF words are for passphrases, so an attacker who knows the list has to try all of it
  ["passphrase word", new Map(EFF.map((w) => [w, EFF.length]))],
];
const LEET = { "@": "a", 4: "a", 8: "b", 3: "e", 6: "g", 1: "i", "!": "i", 0: "o", $: "s", 5: "s", 7: "t", "+": "t", 2: "z" };
const ROWS = ["`1234567890-=", "qwertyuiop[]", "asdfghjkl;'", "zxcvbnm,./", "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/", "789456123", "147258369"];
const YEAR = new Date().getFullYear();

const log10 = Math.log10;
const lg = (n) => log10(Math.max(1, n));

function variations(token) {
  // Password, PASSWORD, passWord
  const upper = token.replace(/[^A-Z]/g, "").length;
  if (!upper) return 0;
  if (upper === token.length || /^[A-Z][^A-Z]*$/.test(token)) return lg(2);
  return lg(Math.min(2 ** token.length, 2 * token.length ** 2));
}

/** Every pattern in the password as {i, j, kind, log, text}; log is log10 of the guesses. */
export function findPatterns(pw) {
  const out = [];
  const low = pw.toLowerCase();
  const plain = [...low].map((c) => LEET[c] ?? c).join("");
  const n = pw.length;
  const add = (i, j, kind, log, info) => out.push({ i, j, kind, log: Math.max(log, 0.3), text: pw.slice(i, j), info });

  for (let i = 0; i < n; i++) {
    for (let j = i + 3; j <= Math.min(n, i + 24); j++) {
      const forms = [[low.slice(i, j), 0, ""]];
      if (plain.slice(i, j) !== forms[0][0]) forms.push([plain.slice(i, j), 0.6, " with letters swapped for symbols"]);
      if (j - i > 3) forms.push([[...low.slice(i, j)].reverse().join(""), 0.3, " written backwards"]);
      for (const [form, extra, how] of forms) {
        for (const [kind, dict] of DICTS) {
          const r = dict.get(form);
          if (r) add(i, j, kind, lg(r) + extra + variations(pw.slice(i, j)), how);
        }
      }
    }
  }

  // aaaa, abcabcabc
  for (const m of pw.matchAll(/(.+?)\1+/gs)) {
    const count = m[0].length / m[1].length;
    if (m[0].length < 3) continue;
    const base = m[1].length === 1 ? lg(charset(m[1])) : m[1].length < 3 ? lg(charset(m[1])) * m[1].length : estimate(m[1]).log;
    add(m.index, m.index + m[0].length, "repeat", base + lg(count), "");
  }

  // abcd, 9876, 2468
  for (let i = 0; i < n - 2; ) {
    const step = pw.charCodeAt(i + 1) - pw.charCodeAt(i);
    let j = i + 1;
    while (j < n && pw.charCodeAt(j) - pw.charCodeAt(j - 1) === step) j++;
    if (j - i >= 3 && step !== 0 && Math.abs(step) <= 2) {
      const easy = /^[aA1zZ09]/.test(pw[i]);
      add(i, j, "sequence", lg((easy ? 4 : /\d/.test(pw[i]) ? 10 : 26) * (step < 0 ? 2 : 1) * (j - i)), "");
    }
    i = Math.max(i + 1, j - 1);
  }

  // qwerty, 1qaz
  for (const row of ROWS) {
    for (const line of [row, [...row].reverse().join("")]) {
      for (let i = 0; i < n; i++) {
        for (let j = Math.min(n, i + line.length); j >= i + 4; j--) {
          if (line.includes(low.slice(i, j))) {
            add(i, j, "keyboard", lg(47 * 4 * (j - i)) + variations(pw.slice(i, j)), "");
            break;
          }
        }
      }
    }
  }

  for (const m of pw.matchAll(/(?=((?:19[3-9]|20[0-4])\d))/g)) add(m.index, m.index + 4, "year", lg(Math.max(20, 2 * Math.abs(YEAR - Number(m[1])))), "");
  for (const m of pw.matchAll(/(?=(\d{1,4}([-/. ])\d{1,2}\2\d{1,4}|\d{8}|\d{6}))/g)) {
    if (isDate(m[1])) add(m.index, m.index + m[1].length, "date", lg(365 * 60 * (m[2] ? 4 : 1)), "");
  }
  for (const m of low.matchAll(/(?=((?:\+?92|0)3\d{9}))/g)) add(m.index, m.index + m[1].length, "phone number", 8.5, "");
  return out;
}

function isDate(s) {
  const p = s.split(/[-/. ]/);
  const tries = p.length === 3 ? [p.map(Number), p.map(Number).reverse()]
    : s.length === 8 ? [[+s.slice(0, 2), +s.slice(2, 4), +s.slice(4)], [+s.slice(6), +s.slice(4, 6), +s.slice(0, 4)]]
      : [[+s.slice(0, 2), +s.slice(2, 4), +s.slice(4)], [+s.slice(4), +s.slice(2, 4), +s.slice(0, 2)]];
  return tries.some(([d, m, y]) => ((d >= 1 && d <= 31 && m >= 1 && m <= 12) || (m >= 1 && m <= 31 && d >= 1 && d <= 12)) && ((y >= 1930 && y <= YEAR + 5) || (y < 100 && s.length < 9)));
}

function charset(s) {
  let n = 0;
  if (/[a-z]/.test(s)) n += 26;
  if (/[A-Z]/.test(s)) n += 26;
  if (/\d/.test(s)) n += 10;
  if (/[\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e ]/.test(s)) n += 33;
  if (/[^\x00-\x7f]/.test(s)) n += 100;
  return n || 1;
}

/** Cheapest way to build the password from patterns and random characters. */
export function estimate(pw) {
  const n = pw.length;
  if (!n) return { log: 0, parts: [] };
  const byEnd = Array.from({ length: n + 1 }, () => []);
  for (const p of findPatterns(pw)) byEnd[p.j].push(p);
  const perChar = lg(charset(pw));
  const best = [{ log: 0, prev: null, part: null, count: 0 }];
  for (let j = 1; j <= n; j++) {
    const before = best[j - 1];
    const joined = before.part?.kind === "random";
    let top = {
      log: before.log + perChar, prev: joined ? before.prev : j - 1, count: before.count + (joined ? 0 : 1),
      part: { kind: "random", i: joined ? before.part.i : j - 1, j, text: pw.slice(joined ? before.part.i : j - 1, j), log: joined ? before.part.log + perChar : perChar },
    };
    for (const p of byEnd[j]) {
      const start = best[p.i];
      // the attacker also has to find out how the pieces are combined
      const log = start.log + p.log + (start.count ? lg(start.count + 1) : 0);
      if (log < top.log) top = { log, prev: p.i, part: p, count: start.count + 1 };
    }
    best.push(top);
  }
  const parts = [];
  for (let j = n; j > 0; j = best[j].prev) parts.unshift(best[j].part);
  return { log: best[n].log, parts };
}

export const ATTACKS = [
  { id: "online", name: "Login page with a limit on tries", perSecond: 100 / 3600 },
  { id: "online-fast", name: "Login page without a limit", perSecond: 100 },
  { id: "slow-hash", name: "Stolen database, slow hash (bcrypt)", perSecond: 1e5 },
  { id: "fast-hash", name: "Stolen database, fast hash (MD5, SHA-1)", perSecond: 1e11 },
];

export function duration(log, perSecond) {
  const s = 10 ** (log - log10(perSecond)) / 2; // found after half of the guesses on average
  if (s < 1) return "less than a second";
  const units = [["second", 60], ["minute", 60], ["hour", 24], ["day", 30.4], ["month", 12], ["year", 100], ["century", 1e4]];
  let v = s;
  for (const [name, size] of units) {
    if (v < size) {
      const r = Math.round(v) || 1;
      return `${r} ${r === 1 ? name : name === "century" ? "centuries" : name + "s"}`;
    }
    v /= size;
  }
  return "millions of years";
}

const LABELS = ["very weak", "weak", "fair", "strong", "very strong"];

export function check(pw) {
  const { log, parts } = estimate(pw);
  const score = log < 4 ? 0 : log < 7.5 ? 1 : log < 11 ? 2 : log < 15 ? 3 : 4;
  return { log, bits: log / log10(2), score, label: LABELS[score], parts, tips: tips(pw, parts, score), times: ATTACKS.map((a) => ({ ...a, time: duration(log, a.perSecond) })) };
}

function tips(pw, parts, score) {
  const out = [];
  const say = (t) => out.includes(t) || out.push(t);
  for (const p of parts) {
    const q = `"${p.text}"`;
    if (p.kind === "common password") say(`${q} is one of the most used passwords${p.info}.`);
    else if (p.kind === "word" && score < 4) say(`${q} is a common word or name${p.info}.`);
    else if (p.kind === "keyboard") say(`${q} is a row on the keyboard.`);
    else if (p.kind === "sequence") say(`${q} is a sequence.`);
    else if (p.kind === "repeat") say(`${q} repeats itself, that adds almost nothing.`);
    else if (p.kind === "year" || p.kind === "date") say(`${q} looks like a ${p.kind}. Birthdays are tried first.`);
    else if (p.kind === "phone number") say(`${q} looks like a phone number.`);
  }
  if (pw.length < 12 && score < 4) say("Use at least 12 characters. Length helps more than symbols.");
  if (score < 3) say("Four or more random words are easy to remember and hard to guess. See the generator below.");
  return out;
}
