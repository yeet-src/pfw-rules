/* Kernel tests: each policy loaded into the real XDP program and driven with
 * live loopback TCP. test/run.mjs proves what a policy decides over bytes it
 * is handed; this proves the parts only the kernel has: reassembly across
 * segments, the window sliding under a long connection, and the match mask a
 * connection keeps from one window to the next.
 *
 *   PFW_CORE=/path/to/pfw-core node test/kernel.mjs [--list] [policy ...]
 *
 * A policy's kernel cases are in its own cases file, beside its others:
 * `test/cases/dir/name.mjs` exports `kernel`, a function handed the helpers
 * below, and is tested on the `port` that file exports. Nothing here names a
 * policy, so a new one adds to no file another change touches.
 *
 * Needs Linux, root, yeetd, and a built pfw-core (bin/vm.bpf.o). It attaches
 * to loopback (ifindex 1) one policy at a time and listens on the policies'
 * own ports (80, 8080, ...), so run it through test/kernel-ns.sh, in a network
 * namespace of its own, never on a host whose loopback carries real traffic.
 * A sibling of pfw-core's own test/kernel/reasm.mjs.
 *
 * --list loads nothing and sends nothing: it runs every cases file's `kernel`
 * with the kernel left out and prints each case's name, on any machine. It
 * shows that a cases file loads and builds its requests.
 */
import net from "node:net";
import { spawn } from "node:child_process";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";

const CORE = process.env.PFW_CORE ?? new URL("../../pfw-core", import.meta.url).pathname;
const root = new URL("../", import.meta.url);
const args = process.argv.slice(2);
const LIST = args.includes("--list");
const only = args.filter((a) => a !== "--list");
const hex = (s) => Buffer.from(s, "latin1").toString("hex");

/* Every cases file that exports `kernel`, in the order of its policy's path.
 * Each policy is tested on its own default port, because that is the port its
 * `reassemble N;` follows. Ports below 1024 need root, or a namespace where
 * net.ipv4.ip_unprivileged_port_start is 0, which in-namespace.sh sets. */
const walk = (dir) => readdirSync(new URL(dir, root)).sort().flatMap((f) => statSync(new URL(dir + f, root)).isDirectory() ? walk(dir + f + "/") : f.endsWith(".mjs") ? [dir + f] : []);
const policies = [];
for (const cases of walk("test/cases/")) {
  const file = cases.slice("test/cases/".length).replace(/\.mjs$/, ".pfc");
  if (only.length && !only.some((o) => file.includes(o))) continue;
  const mod = await import(new URL(cases, root));
  if (typeof mod.kernel === "function") policies.push({ file, port: mod.port ?? 80, kernel: mod.kernel });
}
let PORT = 0;

async function withPolicy(file, knobs, fn) {
  console.log(`\n${file} on :${PORT}${Object.keys(knobs).length ? "  " + JSON.stringify(knobs) : ""}`);
  if (LIST) return fn();
  const k = Object.entries(knobs).map(([n, v]) => `${n}=${v}`).join(",");
  const child = spawn("yeet", ["run", "scripts/apply-and-hold.mjs", "--src", hex(readFileSync(new URL(file, root), "latin1")), "--iface", "1", "--hold", "120", "--knobs", k], { cwd: CORE });
  let out = "";
  child.stdout.on("data", (d) => { out += d; });
  child.stderr.on("data", (d) => { out += d; });
  /* 90 seconds, as pfw-core's own kernel tests give it: on a busy runner the first load can take most of a minute. */
  for (let i = 0; i < 900 && !/READY|COMPILE FAIL/.test(out); i++) await sleep(100);
  if (!/READY/.test(out)) { child.kill("SIGKILL"); throw new Error(`${file}: loader never READY:\n${out.slice(-2000)}`); }
  try { return await fn(); } finally { child.kill("SIGINT"); await sleep(600); }
}

let fail = 0, n = 0;
const check = (name, cond, detail) => { n++; if (LIST) return console.log(`  -    ${name}`); if (!cond) fail++; console.log(`  ${cond ? "ok  " : "FAIL"} ${name}${!cond && detail ? ": " + detail : ""}`); };

/* The server keeps what each connection sent, keyed by the tag in its first line. */
const seen = new Map();
const keep = (s) => {
  let buf = "";
  s.on("data", (d) => { buf += d.toString("latin1"); const t = buf.match(/X-Tag: (\w+)/); if (t) seen.set(t[1], buf); });
  s.on("error", () => {});
};
const servers = new Map();
const listen = async (port, onConn) => { const srv = net.createServer(onConn); await new Promise((r) => srv.listen(port, "127.0.0.1", r)); return srv; };
if (!LIST) for (const port of new Set(policies.map((p) => p.port))) servers.set(port, await listen(port, keep));
const closeServers = () => { for (const srv of servers.values()) srv.close(); };

/* One connection; each chunk is its own segment. -> { reset, received } */
let tagN = 0;
async function conn(chunks) {
  if (LIST) return { reset: false, received: "" };
  const tag = `t${++tagN}`;
  let reset = false;
  const s = net.connect({ port: PORT, host: "127.0.0.1" });
  s.setNoDelay(true);
  s.on("error", (e) => { if (e.code === "ECONNRESET" || e.code === "EPIPE") reset = true; });
  await new Promise((r) => { s.once("connect", r); s.once("error", r); });
  s.write(`OPTIONS * HTTP/1.1\r\nHost: t\r\nX-Tag: ${tag}\r\n\r\n`);
  await sleep(25);
  for (const c of chunks) { if (s.destroyed) break; s.write(Buffer.from(c, "latin1")); await sleep(15); }
  await sleep(700);
  const open = !s.destroyed && !reset;
  s.destroy();
  await sleep(50);
  return { reset: !open, received: seen.get(tag) ?? "" };
}
const blocked = async (name, chunks, marker = "TAILMARK") => { const r = await conn([...chunks, marker]); check(name, r.reset && !r.received.includes(marker), `reset=${r.reset} received=${r.received.length}B`); };
const carried = async (name, chunks, marker = "TAILMARK") => { const r = await conn([...chunks, marker]); check(name, !r.reset && r.received.endsWith(marker), `reset=${r.reset} received=${r.received.length}B`); };

/* Deterministic bytes that look like a compressed upload: every value, no pattern. */
function noise(len, seed = 1) { let x = seed >>> 0; let s = ""; for (let i = 0; i < len; i++) { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; s += String.fromCharCode(x & 0xff); } return s; }
const segs = (s, size = 1400) => { const o = []; for (let i = 0; i < s.length; i += size) o.push(s.slice(i, i + size)); return o; };
const pad = (len) => "a".repeat(len);
const B = "----WebKitFormBoundary7MA4YWxkTrZu0gW";
const upload = (len, extra = "") => { const body = `--${B}\r\nContent-Disposition: form-data; name="photo"; filename="a.bin"\r\nContent-Type: application/octet-stream\r\n\r\n${noise(len)}\r\n--${B}--\r\n`;
  return `POST /upload.php HTTP/1.1\r\nHost: t\r\nContent-Type: multipart/form-data; boundary=${B}\r\n${extra}Content-Length: ${body.length}\r\n\r\n${body}`; };
const get = (t, h = "") => `GET ${t} HTTP/1.1\r\nHost: t\r\n${h}\r\n`;

/* One connection with no tagged request before it. -> whether it stayed open */
const opens = async (chunks) => { if (LIST) return true; let reset = false; const s = net.connect({ port: PORT, host: "127.0.0.1" }); s.setNoDelay(true); s.on("error", (e) => { if (e.code === "ECONNRESET" || e.code === "EPIPE") reset = true; });
  await new Promise((r) => { s.once("connect", r); s.once("error", r); });
  for (const c of chunks) { if (s.destroyed) break; s.write(Buffer.from(c, "latin1")); await sleep(15); }
  await sleep(700); const open = !s.destroyed && !reset; s.destroy(); await sleep(50); return open; };
/* For a policy that judges how a connection opens: while fn runs, the port
 * has a plain listener in place of the one that keeps tagged requests. */
async function untagged(fn) {
  if (LIST) return fn();
  servers.get(PORT).close(); servers.delete(PORT); await sleep(100);
  const conns = [];
  const raw = await listen(PORT, (s) => { s.on("data", () => {}); s.on("error", () => {}); conns.push(s); });
  try { return await fn(); } finally { raw.close(); for (const s of conns) s.destroy(); await sleep(100); servers.set(PORT, await listen(PORT, keep)); }
}

try {
  for (const p of policies) {
    PORT = p.port;
    const before = n;
    await p.kernel({ withPolicy: (knobs, fn) => withPolicy(p.file, knobs, fn), conn, carried, blocked, check, opens, untagged, get, segs, pad, upload, noise, B, port: p.port, root, readFileSync, sleep });
    if (n === before) { fail++; console.log(`\n${p.file}\n  FAIL its kernel cases test nothing`); }
  }
} finally { closeServers(); }

console.log(LIST ? `\n${n} cases in ${policies.length} policies` : `\n${n - fail}/${n} passed`);
process.exit(fail ? 1 : 0);
