/* Differential fuzzing, for the scripts here: the same spelling is put to the
 * real server and to the policy, and the two answers are compared.
 *
 *   PFW_CORE=/path/to/pfw-core node test/real/<product>.mjs <port>
 *
 * A script asks a server which spellings it reads with the ones somebody
 * thought of. This makes a few thousand more from the plain spelling, by a
 * generator with a seed, so a run can be made again exactly. A spelling the
 * server reads and the policy passes is a miss: a way round the policy. One
 * the policy resets and the server does not read costs nothing but is
 * counted, since many of them mean the policy is wider than it need be.
 *
 * Nothing made here is an attack. A spelling is the name of an endpoint, a
 * parameter or a header written another way; what it is sent with is the
 * script's to choose, and must do no harm. */
import { readFileSync } from "node:fs";

const core = process.env.PFW_CORE ?? new URL("../../../pfw-core", import.meta.url).pathname;
const root = new URL("../../", import.meta.url);

/* The policy as test/run.mjs runs it: the same bytecode as the kernel, over
 * exactly the bytes it is handed, as one segment. */
export async function load(policy) {
  let compile, toProgram;
  try {
    ({ compile } = await import(`${core}/src/clang/index.js`));
    ({ toProgram } = await import(`${core}/src/program/index.js`));
  } catch (e) {
    console.error(`cannot load pfw-core from ${core}: ${e.message}\nset PFW_CORE to a pfw-core checkout`);
    process.exit(2);
  }
  const c = compile(readFileSync(new URL(policy, root), "utf8"));
  if (!c.ok) { console.error(`${policy} does not compile: ${JSON.stringify(c.errors)}`); process.exit(2); }
  const prog = toProgram(c);
  return (bytes, opts = {}) =>
    prog.exec(Uint8Array.from(Buffer.from(bytes, "latin1")), { flow: {}, source: {}, bucket: {}, now: 0n, src: "192.0.2.10", sport: 51514, ...opts }).verdict !== "pass";
}

/* mulberry32: small, and the same numbers from the same seed everywhere. */
export function rng(seed) {
  let a = seed >>> 0;
  return () => { a = (a + 0x6d2b79f5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}

const hex = (ch, upper) => "%" + (upper ? ch.charCodeAt(0).toString(16).toUpperCase() : ch.charCodeAt(0).toString(16)).padStart(2, "0");
/* Ways a server may read two spellings as one name. Each takes the spelling's
 * pieces, one a character of the plain name, and changes one piece. */
const WAYS = [
  ["case", (p, i, r) => { const c = p[i]; p[i] = c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase(); }],
  ["percent", (p, i, r) => { if (p[i].length === 1) p[i] = hex(p[i], r() < 0.5); }],
  ["percent twice", (p, i, r) => { if (p[i].length === 1) p[i] = "%25" + hex(p[i], r() < 0.5).slice(1); }],
  ["plus before", (p, i) => { p[i] = "+" + p[i]; }],
  ["space before", (p, i) => { p[i] = "%20" + p[i]; }],
  ["tab before", (p, i) => { p[i] = "%09" + p[i]; }],
  ["semicolon before", (p, i) => { p[i] = ";" + p[i]; }],
  ["nul before", (p, i) => { p[i] = "%00" + p[i]; }],
  ["doubled", (p, i) => { p[i] = p[i] + p[i]; }],
  ["dropped", (p, i) => { p[i] = ""; }],
  ["fullwidth", (p, i) => { const c = p[i]; if (c.length === 1 && c > " " && c < "\x7f") p[i] = encodeURIComponent(String.fromCharCode(c.charCodeAt(0) + 0xfee0)); }],
];
/* Path routing can also discard a parameter after a segment, remove dot
 * segments, and collapse repeated slashes. Keep these changes opt-in:
 * parameter and descriptor tests do not ask a server about path segments. */
export const pathWays = [
  ["path parameter", (p) => { p.push(";x=1"); }],
  ["dot segment", (p) => { p.unshift("./"); }],
  ["parent segment", (p) => { p.unshift("x/../"); }],
  ["repeated slash", (p) => { p.unshift("/"); }],
];
/* Oracle Net descriptors accept raw ASCII whitespace around a key/value but
 * do not percent-decode it. Keep these additional mutations opt-in so the
 * HTTP fuzz runs keep their established seeds and spellings. */
export const descriptorWays = [
  ["raw space before", (p, i) => { p[i] = " " + p[i]; }],
  ["raw tab before", (p, i) => { p[i] = "\t" + p[i]; }],
  ["raw CR before", (p, i) => { p[i] = "\r" + p[i]; }],
  ["raw LF before", (p, i) => { p[i] = "\n" + p[i]; }],
  ["raw space after", (p, i) => { p[i] += " "; }],
  ["raw tab after", (p, i) => { p[i] += "\t"; }],
  ["quoted value", (p) => { const eq = p.indexOf("="); if (eq >= 0) { p.splice(eq + 1, 0, '"'); p.push('"'); } }],
  ["quoted key", (p) => { const eq = p.indexOf("="); if (eq >= 0) { p.splice(eq, 0, '"'); p.unshift('"'); } }],
  ["quoted padded key", (p) => { const eq = p.indexOf("="); if (eq >= 0) { p.splice(eq, 0, ' ', '"'); p.unshift('"', ' '); } }],
];
/* One spelling of `plain`: one to three changes, and which they were. */
export function spell(plain, rnd, ways = WAYS) {
  const pieces = [...plain], how = [];
  for (let k = 1 + Math.floor(rnd() * 3); k > 0; k--) {
    const [name, change] = ways[Math.floor(rnd() * ways.length)];
    change(pieces, Math.floor(rnd() * pieces.length), rnd);
    how.push(name);
  }
  return { text: pieces.join(""), how };
}

/* Puts `n` spellings of `plain` to the server and to the policy, in each of
 * the `places` a name can stand (a query, a form body, a multipart field).
 * A place is { name, reads, bytes }: reads(spelling) asks the server and
 * resolves true if it read the spelling as the plain name, and
 * bytes(spelling) is the request the policy is to judge, which may differ
 * from the one sent: a server is asked with something harmless, and the
 * policy shown the same spelling carrying what it exists to reset.
 * Returns the counts and the misses, and prints them. */
export async function differ({ policy, plain, places, n = 4000, seed = 1, opts = {}, wide = 8, extraWays = [] }) {
  const resets = await load(policy), rnd = rng(seed);
  const ways = [...WAYS, ...extraWays];
  const seen = new Set(), todo = [];
  for (let tries = 0; todo.length < n && tries < n * 20; tries++) {
    const place = places[Math.floor(rnd() * places.length)], s = spell(plain, rnd, ways);
    const key = place.name + "\0" + s.text;
    if (s.text === plain || seen.has(key)) continue;
    seen.add(key); todo.push({ place, ...s });
  }
  const out = { sent: 0, read: 0, matched: 0, wider: 0, missed: [], byWay: {}, readExamples: {} };
  let next = 0;
  await Promise.all(Array.from({ length: wide }, async () => {
    while (next < todo.length) {
      const t = todo[next++];
      const read = await t.place.reads(t.text), reset = resets(t.place.bytes(t.text), opts);
      out.sent++;
      if (read) { out.read++; if (reset) out.matched++; else out.missed.push(t); for (const w of new Set(t.how)) { out.byWay[w] = (out.byWay[w] ?? 0) + 1; out.readExamples[w] ??= t.text; } }
      else if (reset) out.wider++;
    }
  }));
  console.log(`\nfuzz ${policy}: seed ${seed}, sent ${out.sent}, the server read ${out.read}, of which the policy reset ${out.matched} and missed ${out.missed.length}; reset though not read ${out.wider}`);
  console.log(`  read by way of: ${Object.entries(out.byWay).sort((a, b) => b[1] - a[1]).map(([w, c]) => `${w} ${c}`).join(", ") || "none"}`);
  for (const m of out.missed.slice(0, 25)) console.log(`  MISS ${m.place.name}: ${JSON.stringify(m.text)} (${m.how.join(", ")})`);
  if (out.missed.length > 25) console.log(`  and ${out.missed.length - 25} more`);
  return out;
}
