import assert from "node:assert/strict";
import { test } from "node:test";
import { findCount, lookup, sha1 } from "../breach.js";
import EFF from "../data/eff-words.js";
import { below, passphrase, randomPassword } from "../generate.js";
import { check, duration, estimate, findPatterns } from "../strength.js";

test("known bad passwords are very weak", () => {
  for (const p of ["password", "123456", "qwerty", "P@ssw0rd", "drowssap", "aaaaaaaaaaaa", "abcdefgh", "pakistan123", "1qaz2wsx"]) assert.equal(check(p).score, 0, `${p} ${check(p).log}`);
});

test("typical 'clever' passwords are still weak", () => {
  for (const p of ["Ahmed1999", "Lahore@2024", "ali03001234567", "Summer2025!", "14081999", "qwertyqwerty"]) assert.ok(check(p).score <= 1, `${p} ${check(p).log}`);
});

test("random passwords and passphrases are strong", () => {
  for (const p of ["vT9#kQ2m!xR7pL", "correctly-molecule-snowsuit-tapestry-grub", "xkqjzvbwmhtrpdy"]) assert.ok(check(p).score >= 3, `${p} ${check(p).log}`);
});

test("a random password gets about its real entropy", () => {
  const { log } = estimate("vT9#kQ2m!xR7pL");
  assert.ok(Math.abs(log - 14 * Math.log10(95)) < 1.5, String(log));
});

test("longer never means weaker", () => {
  let last = 0;
  for (let i = 1; i <= 20; i++) {
    const { log } = estimate("kV8#rT2$wQ5!mZ9@pL3%".slice(0, i));
    assert.ok(log >= last);
    last = log;
  }
});

test("patterns", () => {
  const kinds = (p) => new Set(findPatterns(p).map((x) => x.kind));
  assert.ok(kinds("x12-05-2001y").has("date"));
  assert.ok(kinds("in1987").has("year"));
  assert.ok(kinds("asdfgh").has("keyboard"));
  assert.ok(kinds("9876").has("sequence"));
  assert.ok(kinds("abab").has("repeat"));
  assert.ok(kinds("03219876543").has("phone number"));
  assert.ok(!kinds("99999999").has("date"));
});

test("parts cover the whole password and tips name the problem", () => {
  const r = check("Ahmed1999xy");
  assert.equal(r.parts.map((p) => p.text).join(""), "Ahmed1999xy");
  assert.match(r.tips.join(" "), /"Ahmed" is a common word or name/);
  assert.match(r.tips.join(" "), /"1999" looks like a year/);
  assert.deepEqual(check("").parts, []);
});

test("very long input stays fast", () => {
  const t = performance.now();
  estimate("aB3$".repeat(60) + "x".repeat(60));
  assert.ok(performance.now() - t < 3000);
});

test("durations", () => {
  assert.equal(duration(2, 1000), "less than a second");
  assert.equal(duration(Math.log10(480), 1), "4 minutes");
  assert.equal(duration(30, 1), "millions of years");
});

test("sha1 and range answer", async () => {
  assert.equal(await sha1("password"), "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
  assert.equal(findCount("AAA:3\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:52256179\r\nBBB:0", "1E4C9B93F3F0682250B6CF8331B7EE68FD8"), 52256179);
  assert.equal(findCount("AAA:0", "AAA"), 0);
});

test("only five characters of the hash are sent", async () => {
  const urls = [];
  const fake = async (url) => {
    urls.push(url);
    return { ok: true, text: async () => "1E4C9B93F3F0682250B6CF8331B7EE68FD8:7" };
  };
  assert.equal((await lookup("password", fake)).count, 7);
  assert.deepEqual(urls, ["https://api.pwnedpasswords.com/range/5BAA6"]);
  await assert.rejects(lookup("x", async () => ({ ok: false, status: 503 })), /503/);
  await assert.rejects(lookup("x", async () => { throw new TypeError("offline"); }), /No connection/);
});

test("fair random numbers", () => {
  const values = [4294967295, 4294967290, 7];
  assert.equal(below(10, (a) => (a[0] = values.shift())), 7); // the first two are in the uneven rest
  const seen = new Set(Array.from({ length: 500 }, () => below(6)));
  assert.deepEqual([...seen].sort(), [0, 1, 2, 3, 4, 5]);
});

test("generators", () => {
  assert.equal(EFF.length, 7776);
  const p = passphrase({ words: 5, separator: " " });
  assert.equal(p.text.split(" ").length, 5);
  assert.ok(Math.abs(p.bits - 64.6) < 0.1);
  assert.match(passphrase({ words: 3, capitals: true, number: true, separator: "." }).text, /^[A-Z].*\d/);
  for (let i = 0; i < 50; i++) {
    const { text } = randomPassword({ length: 12 });
    assert.ok(text.length === 12 && /[a-z]/.test(text) && /[A-Z]/.test(text) && /\d/.test(text) && /[^\w]|_/.test(text));
  }
});
