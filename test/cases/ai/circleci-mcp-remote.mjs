/* CircleCI MCP Server 0.19.2, installed from npm, served the remote HTTP
 * transport on 127.0.0.1:18000. Source routes at 0.19.1 and the fix are in
 * src/transports/unified.ts. The POST bodies here invoke no tools. */
export const port = 8000;

export default function ({ f, run, stream, req, get, post }) {
  const web = { dport: port };
  const backslash = String.fromCharCode(92);
  const trusted = { ...web, src: "127.0.0.1", knobs: { trust_loopback: 1 } };
  const mcp = (path = "/mcp", headers = "", body = "") => post(path, headers, body);

  // Each accepted /mcp path spelling with a remote POST is denied.
  for (const [name, data] of [
    ["plain MCP POST", mcp()],
    ["upper-case path", mcp("/MCP")],
    ["mixed-case path and trailing slash", mcp("/mCp/")],
    ["query on MCP path", mcp("/mcp?sessionId=harmless")],
    ["fragment on MCP path", mcp("/mcp#x")],
    ["slash and fragment on MCP path", mcp("/mcp/#x")],
    ["absolute-form request target", mcp("http://localhost:8000/mcp")],
    ["absolute-form target with a long host", mcp(`http://${"a".repeat(400)}.test/mcp`)],
    ["absolute-form target with a plus in its authority", mcp(`http://${"a".repeat(400)}.test+/Mcp`)],
    ["forged Host and no Origin", mcp("/mcp", "Host: localhost:8000\r\n")],
    ["Origin present", mcp("/mcp", "Origin: http://localhost:8000\r\n")],
    ["harmless JSON-RPC request", mcp("/mcp", "Content-Type: application/json\r\n", '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')],
    ["chunked body", req("POST", "/mcp", "Transfer-Encoding: chunked\r\n", "0\r\n\r\n")],
    ["compressed body", mcp("/mcp", "Content-Encoding: gzip\r\n")],
    ["padded query", mcp(`/mcp?x=${"a".repeat(600)}`)],
  ]) run(f, name, data, "rst(circleci_remote_post)", web);
  for (const a of ["m", "M"]) for (const b of ["c", "C"]) for (const c of ["p", "P"])
    run(f, `all path case spellings: /${a}${b}${c}`, mcp(`/${a}${b}${c}`), "rst(circleci_remote_post)", web);
  stream(f, "MCP path split across TCP segments", ["POST /mc", "p HTTP/1.1\r\nHost: t\r\n\r\n"], "rst(circleci_remote_post)", web);
  stream(f, "absolute target with 6 kB of authority", ["POST http://", ...Array(5).fill("a".repeat(1200)), ".test/mcp HTTP/1.1\r\nHost: t\r\n\r\n"], "rst(circleci_remote_post)", web);
  run(f, "second request on a connection", get("/ping") + mcp(), "rst(circleci_remote_post)", web);
  run(f, "POST body quoting an MCP path costs traffic", mcp("/other", "Content-Type: text/plain\r\n", "read /mcp before starting"), "rst(circleci_remote_post)", web);
  run(f, "MCP GET after another POST costs traffic", mcp("/other") + get("/mcp"), "rst(circleci_remote_post)", web);

  // The fixed server exposes GET /ping and GET/DELETE /mcp; none calls a tool.
  for (const [name, data] of [
    ["health check", get("/ping")],
    ["health check with query", get("/ping?ready=1")],
    ["HEAD health check", req("HEAD", "/ping")],
    ["MCP SSE GET", get("/mcp")],
    ["MCP SSE GET with query", get("/mcp?sessionId=harmless")],
    ["MCP SSE GET in mixed case", get("/MCP/")],
    ["MCP session DELETE", req("DELETE", "/mcp")],
    ["MCP session DELETE in mixed case", req("DELETE", "/MCP/")],
    ["OPTIONS for MCP", req("OPTIONS", "/mcp")],
    ["unknown page GET", get("/other")],
    ["ordinary query containing the path", get("/ping?next=/mcp")],
    ["POST to health check", mcp("/ping")],
    ["POST to unknown path", mcp("/other")],
    ["POST to encoded path, which server refuses", mcp("/%6dcp")],
    ["POST to encoded c, which server refuses", mcp("/m%63p")],
    ["POST to encoded p, which server refuses", mcp("/mc%70")],
    ["POST to path with a backslash, which server refuses", mcp(`/${backslash}mcp`)],
    ["POST to path ending in a backslash, which server refuses", mcp(`/mcp${backslash}`)],
    ["unrelated multipart upload", mcp("/upload", "Content-Type: multipart/form-data; boundary=x\r\n", "--x--\r\n")],
    ["unrelated header naming the method without a space", get("/ping", "X-Method: POST\r\n")],
    ["tab after POST, rejected by Node", "POST\t/mcp HTTP/1.1\r\nHost: t\r\n\r\n"],
    ["GET body quoting lowercase post", req("GET", "/ping", "Content-Type: text/plain\r\n", "post /mcp HTTP/1.1")],
  ]) run(f, name, data, "pass", web);
  run(f, "lowercase post, rejected by Node", req("post", "/mcp"), "pass", web);
  run(f, "mixed-case Post, rejected by Node", req("Post", "/mcp"), "pass", web);
  run(f, "a trusted loopback MCP POST", mcp("/mcp", "Content-Type: application/json\r\n", '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'), "pass", trusted);
  run(f, "another trusted loopback address", mcp(), "pass", { ...trusted, src: "127.0.0.2" });
  run(f, "trust knob does not admit another source", mcp(), "rst(circleci_remote_post)", { ...trusted, src: "192.0.2.10" });
  run(f, "loopback remains blocked by default", mcp(), "rst(circleci_remote_post)", { ...web, src: "127.0.0.1" });
  run(f, "same POST on another port", mcp(), "pass", { ...web, dport: 80 });
  run(f, "port knob", mcp(), "rst(circleci_remote_post)", { ...web, dport: 80, knobs: { port: 80 } });
}

export const e2e = ({ url }) => [
  { name: "remote MCP POST", curl: ["-H", "Content-Type: application/json", "-d", '{"jsonrpc":"2.0","id":1,"method":"tools/list"}', `${url}/mcp`], want: "cut" },
  { name: "POST with an absolute target", raw: `POST http://localhost:8000/mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n`, want: "cut" },
  { name: "health check GET", curl: [`${url}/ping`], want: "served" },
  { name: "MCP session DELETE", curl: ["-X", "DELETE", `${url}/mcp`], want: "served" },
  { name: "loopback client permitted by knob", knobs: { trust_loopback: 1 }, curl: ["-d", "{}", `${url}/mcp`], want: "served" },
];

export async function kernel({ withPolicy, carried, blocked, get, segs, pad }) {
  await withPolicy({}, async () => {
    await carried("GET health and MCP session DELETE", [get("/ping"), `DELETE /mcp HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await carried("unrelated POST and multipart upload", [`POST /other HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n`, `POST /upload HTTP/1.1\r\nHost: t\r\nContent-Type: multipart/form-data; boundary=x\r\nContent-Length: 7\r\n\r\n--x--\r\n`]);
    await carried("a long GET request", segs(get(`/ping?x=${pad(40_000)}`)));
    await blocked("plain remote MCP POST", [`POST /mcp HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("POST method split across segments", ["PO", "ST /mcp HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("MCP path split across segments", ["POST /mc", "p HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("padded query keeps POST visible", [`POST /mcp?x=${pad(700)} HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("absolute target with 6 kB of authority", ["POST http://", ...segs(pad(6000)), ".test/mcp HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("MCP POST after 12 kB of ordinary traffic", [...Array.from({ length: 30 }, (_, i) => get(`/ping?i=${i}`, `X-Pad: ${pad(350)}\r\n`)), `POST /mcp HTTP/1.1\r\nHost: t\r\n\r\n`]);
  });
  await withPolicy({ trust_loopback: 1 }, async () => {
    await carried("trusted loopback MCP client", [`POST /mcp HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n`, get("/ping")]);
  });
}
