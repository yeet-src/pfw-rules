/* Spiral 3.17.0/3.17.1 source gives the sid alphabet and default cookie name.
 * PHP 8.4.28's built-in server returned $_COOKIE for harmless spellings:
 * raw/encoded separators, quotes, whitespace, duplicates, name case and +.
 * A complete Spiral HTTP server was not run (Packagist was unreachable). */
export const port = 8080;

export default function ({ f, run, stream, get, post, req, multipart, part }) {
  const web = { dport: port };
  const cookie = (value, name = "sid") => `Cookie: ${name}=${value}\r\n`;
  const page = (value, name) => get("/dashboard", cookie(value, name));
  const bad = "rst(spiral_sid_invalid)";
  const long = "rst(spiral_sid_long)";

  for (const [label, headers] of [
    ["raw slash", cookie("alpha/beta")],
    ["raw backslash", cookie("alpha\\beta")],
    ["encoded slash, lower hex", cookie("alpha%2fbeta")],
    ["encoded slash, upper hex", cookie("alpha%2Fbeta")],
    ["encoded backslash, lower hex", cookie("alpha%5cbeta")],
    ["encoded backslash, upper hex", cookie("alpha%5Cbeta")],
    ["encoded dot", cookie("alpha%2ebeta")],
    ["plain dot", cookie("alpha.beta")],
    ["a plus, which PHP keeps literal", cookie("alpha+beta")],
    ["a quoted value, quotes are retained", cookie('"alpha/beta"')],
    ["encoded space", cookie("alpha%20beta")],
    ["a plain space", cookie("alpha beta")],
    ["a tab in the value", cookie("alpha\tbeta")],
    ["an equals sign", cookie("alpha=beta")],
    ["a colon", cookie("alpha:beta")],
    ["a non-ASCII byte", cookie("alpha\xe9beta")],
    ["second cookie after a semicolon", "Cookie: other=ok;sid=alpha/beta\r\n"],
    ["second cookie after spaces", "Cookie: other=ok;   sid=alpha/beta\r\n"],
    ["second cookie after a tab", "Cookie: other=ok;\tsid=alpha/beta\r\n"],
    ["second cookie after a vertical tab", "Cookie: other=ok;\vsid=alpha/beta\r\n"],
    ["second cookie after a form feed", "Cookie: other=ok;\fsid=alpha/beta\r\n"],
    ["a space before equals, read by RoadRunner", "Cookie: sid =alpha/beta\r\n"],
    ["a tab before equals, read by RoadRunner", "Cookie: sid\t=alpha/beta\r\n"],
    ["a lower-case header name", "cookie: sid=alpha/beta\r\n"],
    ["an upper-case header name", "COOKIE: sid=alpha/beta\r\n"],
    ["a second Cookie header", "Cookie: other=ok\r\nCookie: sid=alpha/beta\r\n"],
    ["after 3 kB of earlier cookies", `Cookie: ${"other=ok; ".repeat(300)}sid=alpha/beta\r\n`],
    ["a second bad sid, even though PHP uses the first", "Cookie: sid=good; sid=alpha/beta\r\n"],
  ]) run(f, `sid ${label}`, get("/dashboard", headers), bad, web);

  run(f, "a bad sid on an API route", get("/api/user", cookie("alpha/beta")), bad, web);
  run(f, "a bad sid on HTTP/1.0", `GET /dashboard HTTP/1.0\r\nHost: example.test\r\n${cookie("alpha/beta")}\r\n`, bad, web);
  run(f, "a bad sid after a good request on the same connection", get("/", cookie("good")) + page("alpha/beta"), bad, web);
  run(f, "a benign encoded slash in sid still costs this connection", page("alpha%2fbeta"), bad, web);

  run(f, "129 raw allowed bytes", page("A".repeat(129)), long, web);
  run(f, "257 raw allowed bytes", page("A".repeat(257)), long, web);
  run(f, "600 raw allowed bytes", page("A".repeat(600)), long, web);
  run(f, "a separator after 300 allowed bytes", page("A".repeat(300) + "/beta"), bad, web);
  run(f, "an encoded separator after 300 allowed bytes", page("A".repeat(300) + "%2fbeta"), bad, web);
  run(f, "a long percent-encoded ordinary ID is reset", page("%41".repeat(80)), bad, web);
  run(f, "48 spaces after Cookie before a good sid", get("/dashboard", `Cookie:${" ".repeat(48)}sid=abc123\r\n`), "rst(spiral_sid_padding)", web);
  run(f, "48 spaces after sid before a good value", get("/dashboard", `Cookie: sid${" ".repeat(48)}=abc123\r\n`), "rst(spiral_sid_padding)", web);
  run(f, "300 spaces after a semicolon before a good sid", get("/dashboard", `Cookie: other=ok;${" ".repeat(300)}sid=abc123\r\n`), "rst(spiral_sid_padding)", web);
  run(f, "ordinary text that spells a semicolon sid cookie is reset", post("/api/notes", "Content-Type: text/plain\r\n", "memo; sid=alpha/beta"), bad, web);
  run(f, "ordinary text quoting a Cookie header is reset", post("/api/notes", "Content-Type: text/plain\r\n", "memo Cookie: sid=alpha/beta"), bad, web);

  run(f, "the home page", get("/"), "pass", web);
  run(f, "an ordinary PHP-generated sid on a page", page("f9e2ed3d33ab5c1f205198d642ed9cb1"), "pass", web);
  run(f, "47 spaces after Cookie before a good sid", get("/dashboard", `Cookie:${" ".repeat(47)}sid=abc123\r\n`), "pass", web);
  run(f, "47 spaces after sid before a good value", get("/dashboard", `Cookie: sid${" ".repeat(47)}=abc123\r\n`), "pass", web);
  run(f, "long spaces in an unrelated header", get("/dashboard", `X-Pad: ${" ".repeat(300)}\r\n${cookie("abc123")}`), "pass", web);
  run(f, "the boundary: 128 allowed bytes", page("Ab3,-".repeat(25) + "Ab3"), "pass", web);
  run(f, "an empty sid starts a new session", page(""), "pass", web);
  run(f, "an ordinary API request", get("/api/user", cookie("abc123")), "pass", web);
  run(f, "a form save with an ordinary sid", post("/settings", `Content-Type: application/x-www-form-urlencoded\r\n${cookie("abc123")}`, "theme=dark&display=wide"), "pass", web);
  run(f, "a JSON API call with an ordinary sid", post("/api/items", `Content-Type: application/json\r\n${cookie("abc123")}`, '{"name":"notes"}'), "pass", web);
  run(f, "a multipart upload with an ordinary sid", multipart([part('name="file"; filename="notes.txt"', "hello", "text/plain")], cookie("abc123")), "pass", web);
  run(f, "an unrelated cookie with a slash", get("/dashboard", "Cookie: theme=light/dark\r\n"), "pass", web);
  run(f, "an uppercase SID cookie, which PHP keeps distinct", page("alpha/beta", "SID"), "pass", web);
  run(f, "a percent-encoded cookie name, which PHP does not decode", page("alpha/beta", "%73id"), "pass", web);
  run(f, "a cookie with a prefixed name", page("alpha/beta", "my_sid"), "pass", web);
  run(f, "a semicolon ends the sid value before another cookie's slash", get("/dashboard", "Cookie: sid=good; theme=light/dark\r\n"), "pass", web);
  run(f, "a query parameter does not supply the session ID", get("/dashboard?sid=alpha/beta"), "pass", web);
  run(f, "a form body alone does not supply the session ID", post("/settings", "Content-Type: application/x-www-form-urlencoded\r\n", "sid=alpha/beta&theme=dark"), "pass", web);
  run(f, "a JSON body alone does not supply the session ID", post("/api/items", "Content-Type: application/json\r\n", '{"sid":"alpha/beta"}'), "pass", web);
  run(f, "an XML attribute alone does not supply the session ID", post("/api/xml", "Content-Type: application/xml\r\n", '<item sid="alpha/beta"/>'), "pass", web);
  run(f, "an upload with a slash in its name", multipart([part('name="file"; filename="alpha/beta.txt"', "hello", "text/plain")]), "pass", web);
  run(f, "a bad sid on another port", page("alpha/beta"), "pass", { dport: 80 });
  run(f, "a bad sid over UDP", page("alpha/beta"), "pass", { dport: port, proto: 17 });
  stream(f, "a partial sid name followed by a complete request", [get("/", "Cookie: si"), page("alpha/beta")], bad, web);
}

/* Real curl requests against the firewall's test server in CI. */
export const e2e = ({ url }) => [
  { name: "a sid with a raw separator", curl: ["-H", "Cookie: sid=alpha/beta", `${url}/dashboard`], want: "cut" },
  { name: "a sid with an encoded separator", curl: ["-H", "Cookie: sid=alpha%2Fbeta", `${url}/dashboard`], want: "cut" },
  { name: "a sid with a space before equals", curl: ["-H", "Cookie: sid =alpha/beta", `${url}/dashboard`], want: "cut" },
  { name: "an overlong sid", curl: ["-H", `Cookie: sid=${"A".repeat(300)}`, `${url}/dashboard`], want: "cut" },
  { name: "an ordinary PHP-generated sid", curl: ["-H", "Cookie: sid=f9e2ed3d33ab5c1f205198d642ed9cb1", `${url}/dashboard`], want: "served" },
  { name: "an unrelated cookie with a slash", curl: ["-H", "Cookie: theme=light/dark", `${url}/dashboard`], want: "served" },
  { name: "an ordinary API call", curl: ["-H", "Cookie: sid=abc123", `${url}/api/items`], want: "served" },
];

/* In the kernel: test/kernel.mjs loads the policy into the real program and
 * sends these over loopback TCP, each chunk a segment of its own. */
export async function kernel({ withPolicy, carried, blocked, get, segs, pad, upload }) {
  await withPolicy({}, async () => {
    await carried("an ordinary Spiral page and API call", [get("/dashboard", "Cookie: sid=aB19zy-82,abC\r\n"), get("/api/user", "Cookie: sid=abc123; theme=light/dark\r\n")]);
    await carried("a 300 kB upload with an ordinary sid", segs(upload(300_000).replace("Content-Length:", "Cookie: sid=abc123\r\nContent-Length:")));
    await blocked("sid with a separator", [get("/dashboard", "Cookie: sid=alpha/beta\r\n")]);
    await blocked("the sid name split across two TCP segments", ["GET /dashboard HTTP/1.1\r\nHost: t\r\nCookie: si", "d=alpha/beta\r\n\r\n"]);
    await blocked("RoadRunner's sid name with a space before equals", ["GET /dashboard HTTP/1.1\r\nHost: t\r\nCookie: sid ", "=alpha/beta\r\n\r\n"]);
    await blocked("the separator after 6 kB of sid value", ["GET /dashboard HTTP/1.1\r\nHost: t\r\nCookie: sid=", ...segs(pad(6000)), "/beta\r\n\r\n"]);
    await blocked("six kB of whitespace before the sid name", ["GET /dashboard HTTP/1.1\r\nHost: t\r\nCookie: other=ok;", ...segs(" ".repeat(6000)), "sid=alpha/beta\r\n\r\n"]);
    await blocked("sid after 6 kB of earlier cookies", ["GET /dashboard HTTP/1.1\r\nHost: t\r\nCookie: ", ...segs("x=y; ".repeat(1200)), "sid=alpha/beta\r\n\r\n"]);
  });
}
