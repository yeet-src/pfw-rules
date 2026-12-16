/* Next.js 15.2.3 on Node 24 accepted these harmless header spellings;
 * its rawHeaders API route reported whether the field name was parsed. */
export const port = 3000;

export default function ({ f, run, stream, get, post }) {
  const web = { dport: port };
  const page = (headers = "") => get("/", headers);
  const api = (headers = "") => get("/api/probe", headers);
  const h = "x-middleware-subrequest";
  const accepted = [
    ["lower case", `${h}: probe\r\n`],
    ["title case", "X-Middleware-Subrequest: probe\r\n"],
    ["upper case", "X-MIDDLEWARE-SUBREQUEST: probe\r\n"],
    ["mixed case", "x-Middleware-SUBRequest: probe\r\n"],
    ["empty value", `${h}:\r\n`],
    ["no space after colon", `${h}:probe\r\n`],
    ["tab after colon", `${h}:\tprobe\r\n`],
    ["three spaces after colon", `${h}:   probe\r\n`],
    ["two copies", `${h}: probe\r\n${h}: other\r\n`],
    ["second among headers", `X-One: 1\r\n${h}: probe\r\n`],
    ["third among headers", `X-One: 1\r\nX-Two: 2\r\n${h}: probe\r\n`],
    ["after an ordinary cookie", `Cookie: session=abc\r\n${h}: probe\r\n`],
    ["on an API route", `${h}: probe\r\n`],
  ];
  for (const [name, headers] of accepted)
    run(f, `the header, ${name}`, name === "on an API route" ? api(headers) : page(headers), "rst(next_subrequest)", web);
  run(f, "POST with the header", post("/api/probe", `${h}: probe\r\nContent-Type: application/json\r\n`, "{}"), "rst(next_subrequest)", web);
  run(f, "a chunked upload with the header", `POST /api/probe HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n${h}: probe\r\n\r\n2\r\n{}\r\n0\r\n\r\n`, "rst(next_subrequest)", web);
  run(f, "the header on the second keep-alive request", page() + api(`${h}: probe\r\n`), "rst(next_subrequest)", web);
  stream(f, "the name split between TCP segments", [`GET /api/probe HTTP/1.1\r\nHost: t\r\nx-middle`, `ware-subrequest: probe\r\n\r\n`], "rst(next_subrequest)", web);
  stream(f, "the name beyond 256 bytes", [`GET /api/probe HTTP/1.1\r\nHost: t\r\nX-Pad: ${"a".repeat(700)}\r\n`, `${h}: probe\r\n\r\n`], "rst(next_subrequest)", web);

  run(f, "ordinary page", page(), "pass", web);
  run(f, "ordinary API request", api("Authorization: Bearer sample\r\n"), "pass", web);
  run(f, "ordinary JSON API POST", post("/api/probe", "Content-Type: application/json\r\n", "{}"), "pass", web);
  run(f, "ordinary text upload", post("/api/probe", "Content-Type: text/plain\r\n", "sample upload"), "pass", web);
  run(f, "ordinary multipart upload", post("/api/probe", "Content-Type: multipart/form-data; boundary=B\r\n", "--B\r\nContent-Disposition: form-data; name=note\r\n\r\nhello\r\n--B--\r\n"), "pass", web);
  run(f, "nearby header name", api("x-middleware-subrequest-id: probe\r\n"), "pass", web);
  run(f, "prefix header name", api("x-middleware-subrequest-extra: probe\r\n"), "pass", web);
  run(f, "missing final letter", api("x-middleware-subreques: probe\r\n"), "pass", web);
  run(f, "underscores are another header", api("x_middleware_subrequest: probe\r\n"), "pass", web);
  run(f, "ordinary middleware header", api("x-middleware-test: probe\r\n"), "pass", web);
  run(f, "header name in a query value", get("/api/probe?q=x-middleware-subrequest:probe"), "pass", web);
  run(f, "header name in a JSON value", post("/api/probe", "Content-Type: application/json\r\n", '{"note":"x-middleware-subrequest: probe"}'), "pass", web);
  run(f, "header name in text prose", post("/api/probe", "Content-Type: text/plain\r\n", "The x-middleware-subrequest: header is internal."), "pass", web);
  run(f, "same bytes on another port", api(`${h}: probe\r\n`), "pass", { dport: 8080 });
  run(f, "port knob", api(`${h}: probe\r\n`), "rst(next_subrequest)", { dport: 8080, knobs: { port: 8080 } });
  run(f, "text upload with a header-shaped line is a documented cost", post("/api/probe", "Content-Type: text/plain\r\n", `hello\r\n${h}: probe\r\n`), "rst(next_subrequest)", web);
}

export const e2e = ({ url }) => [
  { name: "internal header on a page", curl: ["-H", "x-middleware-subrequest: probe", `${url}/`], want: "cut" },
  { name: "internal header on an API call", curl: ["-H", "X-MIDDLEWARE-SUBREQUEST: probe", `${url}/api/probe`], want: "cut" },
  { name: "ordinary page", curl: [`${url}/`], want: "served" },
  { name: "ordinary API call", curl: ["-H", "Authorization: Bearer sample", `${url}/api/probe`], want: "served" },
];

export async function kernel({ withPolicy, carried, blocked, get, segs, pad }) {
  await withPolicy({}, async () => {
    await carried("ordinary page and API requests", [get("/"), get("/api/probe", "Authorization: Bearer sample\r\n")]);
    await carried("large ordinary upload", segs(`POST /api/probe HTTP/1.1\r\nHost: t\r\nContent-Length: 20000\r\n\r\n${pad(20_000)}`));
    await blocked("the internal header", [get("/api/probe", "x-middleware-subrequest: probe\r\n")]);
    await blocked("name split across segments", [`GET /api/probe HTTP/1.1\r\nHost: t\r\nx-middle`, `ware-subrequest: probe\r\n\r\n`]);
    await blocked("header after 6 kB of padding", [`GET /api/probe HTTP/1.1\r\nHost: t\r\nX-Pad: `, ...segs(pad(6000)), `\r\nx-middleware-subrequest: probe\r\n\r\n`]);
  });
}
