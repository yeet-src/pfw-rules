/* CircleCI MCP Server 0.19.2 from npm, remote HTTP mode on localhost.
 * Start with REQUIRE_REQUEST_TOKEN=false, MCP_BIND_HOST=127.0.0.1, and a
 * harmless port. DELETE /mcp returns 204 without invoking any tool; 404
 * means the spelling did not route there. The source gives POST and DELETE
 * the same literal Express path in src/transports/unified.ts. */
import { http, send, status, check, finish, until } from "./lib.mjs";

const port = Number(process.argv[2] ?? 8000);
const backslash = String.fromCharCode(92);
const ask = (target) => http(port, "DELETE", target);
const raw = (target) => `POST ${target} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n`;

if (!(await until(async () => (await http(port, "GET", "/ping")) === 200))) {
  console.error(`no CircleCI MCP Server answering on :${port}`);
  process.exit(2);
}

console.log("CircleCI MCP Server routes these spellings to /mcp");
for (const target of [
  "/mcp", "/MCP", "/mCp/", "/mcp?x=1", "/mcp/#x",
  "/mcp#x", "/MCP/?x=1", "http://localhost:8000/mcp",
  "HTTP://localhost:8000/MCP/", "ftp://localhost:8000/mcp",
  `http://${"a".repeat(400)}.test/mcp`,
  `http://${"a".repeat(6000)}.test/mcp`,
]) check(`DELETE ${target.length > 100 ? target.slice(0, 80) + "…" : target}`, (await ask(target)) === 204);

const spaced = status(await send(port, "DELETE  /mcp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"));
check("two spaces after DELETE", spaced === 204, `status ${spaced}`);
const harmlessPost = await http(port, "POST", "/mcp", "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n", '{"jsonrpc":"2.0","id":1,"method":"tools/list"}');
check("ordinary tools/list POST reaches the handler", harmlessPost === 200, `status ${harmlessPost}`);

console.log("and refuses these spellings as that route");
for (const target of [
  "/%6dcp", "/%4Dcp", "/m%63p", "/mc%70", "/mcp%2f", "/mcp%252f", "/mcp//",
  "//mcp", "/mcp/.", "/x/../mcp", "/mcp;z=1", "/mcp/x",
  "/mcp%00", "/mcp+", "/mcp%20", "/mcp%3fx",
  `/${backslash}mcp`, `/mcp${backslash}`,
  `http://localhost:${port}/${backslash}mcp`,
]) check(`DELETE ${target}`, (await ask(target)) !== 204);
check("GET /ping remains a health check", (await http(port, "GET", "/ping")) === 200);

// The generator mutates the route name in its actual request target. For
// each spelling the fixed server accepts as /mcp, the policy sees the same
// target under POST, including absolute-form targets with a long authority.
if (process.env.FUZZ !== "0") {
  const { differ } = await import("./fuzz.mjs");
  const accepted = new Set();
  const routed = async (target) => { const yes = (await ask(target)) === 204; if (yes) accepted.add(target); return yes; };
  const out = await differ({
    policy: "ai/circleci-mcp-remote.pfc", plain: "/mcp", opts: { dport: 8000 },
    n: Number(process.env.FUZZ ?? 4000), seed: Number(process.env.SEED ?? 20261214),
    places: [
      { name: "origin-form", reads: routed, bytes: (s) => raw(s) },
      { name: "origin-form query", reads: async (s) => routed(`${s}?x=1`), bytes: (s) => raw(`${s}?x=1`) },
      { name: "origin-form trailing slash", reads: async (s) => routed(`${s}/`), bytes: (s) => raw(`${s}/`) },
      { name: "absolute-form", reads: async (s) => routed(`http://localhost:${port}${s}`), bytes: (s) => raw(`http://localhost:${port}${s}`) },
      { name: "absolute-form long authority", reads: async (s) => routed(`http://${"a".repeat(400)}.test${s}`), bytes: (s) => raw(`http://${"a".repeat(400)}.test${s}`) },
    ],
  });
  console.log("  accepted targets:", [...accepted].map((s) => s.length > 100 ? s.slice(0, 40) + "…" + s.slice(-20) : s).sort().join(", "));
  check("no accepted MCP route spelling passes the policy", out.missed.length === 0, `${out.missed.length} misses`);
}
finish();
