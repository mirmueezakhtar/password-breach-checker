import { lookup } from "./breach.js";
import { passphrase, randomPassword } from "./generate.js";
import { check } from "./strength.js";

const $ = (id) => document.getElementById(id);
const pw = $("pw");

function el(tag, text, cls) {
  const e = document.createElement(tag);
  e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

function update() {
  $("result").hidden = !pw.value;
  $("leakResult").textContent = "";
  $("hash").textContent = "press the button first";
  if (!pw.value) return;
  const r = check(pw.value);
  $("meter").dataset.score = r.score;
  $("label").textContent = `${r.label[0].toUpperCase()}${r.label.slice(1)}, about ${Math.round(r.bits)} bits`;
  const visible = pw.type === "text";
  $("parts").replaceChildren(...r.parts.map((p) => {
    const b = el("span", "", p.kind === "random" ? "part" : "part known");
    b.append(el("b", visible ? p.text : "•".repeat(p.text.length)), el("small", p.kind === "random" ? "no pattern" : p.kind));
    return b;
  }));
  // tips quote pieces of the password, so they are shown only when the password itself is visible
  $("tips").replaceChildren(...r.tips.map((t) => el("li", visible ? t : t.replace(/^".*"(?= (is|repeats|looks))/, "One part"))));
  $("times").replaceChildren(...r.times.map((t) => {
    const tr = document.createElement("tr");
    tr.append(el("td", t.name), el("td", t.time));
    return tr;
  }));
}

pw.addEventListener("input", update);
$("show").addEventListener("click", () => {
  const show = pw.type === "password";
  pw.type = show ? "text" : "password";
  $("show").textContent = show ? "Hide" : "Show";
  $("show").setAttribute("aria-pressed", String(show));
  update();
});

$("leak").addEventListener("click", async () => {
  const out = $("leakResult"), asked = pw.value;
  $("leak").disabled = true;
  out.className = "";
  out.textContent = "Checking...";
  try {
    const { count, prefix, hash } = await lookup(asked);
    if (pw.value !== asked) return; // typed on in the meantime
    $("hash").textContent = `${prefix} is sent, ${hash.slice(5)} stays here`;
    out.className = count ? "bad" : "good";
    out.textContent = count
      ? `Yes, it appears ${count.toLocaleString("en")} times in known leaks. Do not use it anywhere.`
      : "Not in the known leaks. That alone does not make it strong.";
  } catch (e) {
    out.className = "warn";
    out.textContent = e.message;
  } finally {
    $("leak").disabled = false;
  }
});

// --- generator ---
const mode = () => document.querySelector("[name=mode]:checked").value;
function make() {
  const words = mode() === "words";
  const n = Number($("len").value);
  $("lenOut").textContent = n;
  const r = words
    ? passphrase({ words: n, separator: $("sep").value, capitals: $("caps").checked, number: $("num").checked })
    : randomPassword({ length: n, symbols: $("sym").checked });
  $("made").textContent = r.text;
  $("bits").textContent = `${Math.round(r.bits)} bits${r.bits < 60 ? ", make it longer for important accounts" : ""}`;
}
for (const b of document.querySelectorAll("[name=mode]")) {
  b.addEventListener("change", () => {
    const words = mode() === "words";
    Object.assign($("len"), words ? { min: 3, max: 10, value: 5 } : { min: 8, max: 40, value: 16 });
    document.querySelectorAll("[data-for]").forEach((s) => (s.hidden = s.dataset.for !== mode()));
    make();
  });
}
for (const id of ["len", "sep", "caps", "num", "sym"]) $(id).addEventListener("input", make);
$("again").addEventListener("click", make);
$("copy").addEventListener("click", async (e) => {
  await navigator.clipboard.writeText($("made").textContent);
  e.target.textContent = "Copied";
  setTimeout(() => (e.target.textContent = "Copy"), 1200);
});
make();

if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
