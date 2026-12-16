/* Ask fixed Oracle Database 23.26.4's listener whether a harmless Oracle Net
 * descriptor selects XML DB HTTP. After CONNECT, GET / without Authorization
 * receives HTTP 401 from Oracle XML DB if it did. No affected version and no
 * exploit are used. In CI: Docker Hub gvenzl/oracle-free:23.26.4-slim-faststart,
 * digest sha256:68da94daa0243ff60bb8d595f3152bf8c8c228a95579680196f55c6482137e65,
 * with shared servers and its HTTP port enabled. Locally the same fixed image
 * was entered with tools/image.mjs and a one-user namespace. */
import net from "node:net";
import { check, finish, http, until } from "./lib.mjs";
import { differ, descriptorWays } from "./fuzz.mjs";
import { port as defaultPort, connect, data, harmlessGet, sqlConnect } from "../cases/apps/oracle-xdb-listener.mjs";

const port = Number(process.argv[2] ?? defaultPort);
const XDB = "HTTP 401 from Oracle XML DB";

/* Read just enough for one TNS reply; the first reply is ACCEPT or REFUSE.
 * Only after ACCEPT do we send the harmless HTTP request. */
export function ask(presentation, options = {}) {
  return new Promise((resolve) => {
    let buf = Buffer.alloc(0), stage = 0, ended = false;
    const sock = net.connect(port, "127.0.0.1");
    const { raw, noGet, httpRequest = harmlessGet, ...descriptorOptions } = options;
    const done = (answer) => { if (ended) return; ended = true; clearTimeout(timer); sock.destroy(); resolve(answer); };
    const timer = setTimeout(() => done("timeout"), 2500);
    sock.on("connect", () => sock.write(raw ?? connect(presentation, descriptorOptions)));
    sock.on("data", (part) => {
      buf = Buffer.concat([buf, part]);
      while (buf.length >= 8) {
        const size = buf.readUInt16BE(0) || buf.readUInt32BE(0);
        if (size < 8 || size > 65535) return done("bad TNS frame");
        if (buf.length < size) break;
        const frame = buf.subarray(0, size); buf = buf.subarray(size);
        if (stage === 0) {
          if (frame[4] === 4) return done("TNS REFUSE");
          if (frame[4] !== 2) return done(`TNS ${frame[4]}`);
          if (noGet) return done("TNS ACCEPT");
          stage = 1; sock.write(httpRequest);
        } else {
          const body = frame.subarray(10).toString("latin1");
          const status = body.match(/^HTTP\/1\.1 (\d{3})/);
          return done(status && body.includes("Oracle XML DB") ? `HTTP ${status[1]} from Oracle XML DB` : `TNS ${frame[4]} after HTTP`);
        }
      }
    });
    sock.on("error", (e) => done(e.code ?? "socket error"));
    sock.on("close", () => done("closed"));
  });
}

if (!(await until(async () => (await ask("(PRESENTATION=HTTP)")) === XDB))) {
  console.error(`no fixed Oracle XML DB answering through the listener on :${port}`);
  process.exit(2);
}

console.log("Fixed Oracle 23.26.4 reads these descriptor fields as XML DB HTTP");
for (const s of [
  "(PRESENTATION=HTTP)", "(presentation=http)", "(Presentation=Http)",
  "(PRESENTATION =HTTP)", "(PRESENTATION= HTTP)", "( PRESENTATION=HTTP)",
  "(PRESENTATION\t=HTTP)", "(PRESENTATION=\tHTTP)",
  "(PRESENTATION\r=HTTP)", "(PRESENTATION=\rHTTP)",
  "(PRESENTATION\n=HTTP)", "(PRESENTATION=\nHTTP)",
  "(PRESENTATION=HTTP )", "(PRESENTATION=HTTP\t)",
  "(PRESENTATION=HTTP\r)", "(PRESENTATION=HTTP\n)",
  "(PRESENTATION=\t\r\n HTTP)", "(PRESENTATION=\"HTTP\")",
  "(PRESENTATION=\" HTTP \" )", "(PRESENTATION= http )",
  "(\"PRESENTATION\"=HTTP)", "(\"PRESENTATION\"=\"HTTP\")",
  "( \"PRESENTATION\" = \"HTTP\" )", "(\" PRESENTATION \"=HTTP)",
  "(\"PRESENTATION \"=HTTP)", "(\"PRESENTATION\"=\" HTTP \" )",
  "(PRESENTATION=HTTP)(PRESENTATION=SQL)",
  "(SESSION=RAW)(PRESENTATION=HTTP)", "(PRESENTATION=HTTP)(SESSION=RAW)",
]) check(JSON.stringify(s), (await ask(s)) === XDB);
check("field after 6 kB of CID program text", (await ask("(PRESENTATION=HTTP)", { before: `(CID=(PROGRAM=${"a".repeat(6000)}))` })) === XDB);
check("WebDAV PROPFIND reaches XML DB", (await ask("(PRESENTATION=HTTP)", { httpRequest: data("PROPFIND / HTTP/1.0\r\nHost: localhost\r\n\r\n") })) === XDB);
check("ordinary OPTIONS reaches XML DB", (await ask("(PRESENTATION=HTTP)", { httpRequest: data("OPTIONS / HTTP/1.0\r\nHost: localhost\r\n\r\n") })) === "HTTP 200 from Oracle XML DB");

console.log("\nFixed Oracle does not route these through XML DB HTTP");
for (const s of [
  "(PRESENTATION=HTXP)", "(PRESENTATION=HT%54P)",
  "(PRESENTATION=H TTP)", "(PRESENTATION=H\tTTP)",
  "(PRESENTATION=\vHTTP)", "(PRESENTATION=\fHTTP)",
  "(PRESENTATION='HTTP')", "(PRESENTATION=HTTP/1.1)",
  "(PRESENTATION=HTTP;X)", "(PRESENTATION=HTTP ABC)",
  "(PRESENTATION=HTTP\0)", "(PRESENTATION=HTTP\x01)",
  "(PRESENTATION=SQL)(PRESENTATION=HTTP)",
]) check(JSON.stringify(s), (await ask(s)) === "TNS REFUSE");
check("python-oracledb SQL CONNECT to FREE", (await ask("", { raw: sqlConnect, noGet: true })) === "TNS ACCEPT");
check("separate XML DB HTTP port is reachable outside this policy", (await http(Number(process.env.ORACLE_XDB_HTTP_PORT ?? 8080), "GET", "/")) === 401);
// The listener's accepted ASCII whitespace is checked at all four boundaries;
// other control bytes must not route the request to XML DB HTTP.
for (const [where, make] of [
  ["before key", (ch) => `(${ch}PRESENTATION=HTTP)`],
  ["before equals", (ch) => `(PRESENTATION${ch}=HTTP)`],
  ["after equals", (ch) => `(PRESENTATION=${ch}HTTP)`],
  ["after value", (ch) => `(PRESENTATION=HTTP${ch})`],
]) {
  const failures = [];
  for (let n = 0; n <= 32; n++) {
    const got = await ask(make(String.fromCharCode(n)));
    const shouldRoute = [9, 10, 13, 32].includes(n);
    if (/^HTTP \d{3} from Oracle XML DB$/.test(got) !== shouldRoute) failures.push(`${n}: ${got}`);
  }
  check(`ASCII controls ${where}: only tab, LF, CR, space accepted`, failures.length === 0, failures.join(", "));
}

if (process.env.FUZZ !== "0") {
  const out = await differ({
    policy: "apps/oracle-xdb-listener.pfc", plain: "PRESENTATION=HTTP",
    opts: { dport: defaultPort }, n: Number(process.env.FUZZ ?? 4000),
    seed: Number(process.env.SEED ?? 20261216), wide: 12,
    extraWays: descriptorWays,
    places: [
      { name: "Oracle Net CONNECT", reads: async (s) => /^HTTP \d{3} from Oracle XML DB$/.test(await ask(`(${s})`)), bytes: (s) => connect(`(${s})`) },
      { name: "after SESSION=RAW", reads: async (s) => /^HTTP \d{3} from Oracle XML DB$/.test(await ask(`(${s})`, { before: "(SESSION=RAW)" })), bytes: (s) => connect(`(${s})`, { before: "(SESSION=RAW)" }) },
    ],
  });
  for (const way of ["percent", "dropped"]) if (out.readExamples[way])
    console.log(`  accepted example with ${way}: ${JSON.stringify(out.readExamples[way])}`);
  check("no XML DB HTTP spelling reaches Oracle past the policy", out.missed.length === 0, `${out.missed.length} missed`);
}
finish();
