/* The Zimbra proxy template before and at dcdfd49171fd, and the DocService
 * route at zimbra-10.1.17 and zimbra-10.1.21. A local NGINX 1.26.3 with
 * those location expressions answered the path spellings below. ZCS Network
 * Edition itself was not run. The saved NGINX and Express answers in
 * test/fixtures/zimbra-*-answers.json are checked below. All requests here
 * are harmless. */
export const port = 80;

export default function ({ f, run, stream, get, post, req, root, readFileSync }) {
  const web = { dport: port };
  const cut = "rst(zimbra_docbuilder)";
  const path = "/zdocument/mail-1/docbuilder";
  const harmless = "Content-Type: text/plain\r\nContent-Length: 5\r\n";

  /* Observed replies from a local NGINX with the fixed Zimbra location
   * expressions. Every 403 is a path the policy must reset. */
  const proxyAnswers = JSON.parse(readFileSync(new URL("test/fixtures/zimbra-nginx-1.26.3-answers.json", root)));
  for (const a of proxyAnswers.requests.filter((a) => a.status === 403))
    run(f, `saved NGINX: ${a.name}`, req(a.method, a.target), cut, web);
  /* The unchanged DocService route accepts these harmless POST spellings in
   * an Express 4.21.2 model; the policy must reset them at Zimbra's proxy. */
  const routeAnswers = JSON.parse(readFileSync(new URL("test/fixtures/zimbra-express-4.21.2-answers.json", root)));
  for (const a of routeAnswers.requests.filter((a) => a.status === 204))
    run(f, `saved Express: ${a.method} ${a.target}`, req(a.method, `/zdocument/mail-1${a.target}`), cut, web);

  /* NGINX 403: it normalizes the URI before matching its fixed route. */
  for (const [name, target] of [
    ["plain", path],
    ["upper-case handler", "/zdocument/mail-1/DOCBUILDER"],
    ["mixed-case handler", "/zdocument/mail-1/DocBuilder"],
    ["handler with a suffix, as the fixed proxy blocks", "/zdocument/mail-1/docbuilderx"],
    ["handler with a trailing slash", "/zdocument/mail-1/docbuilder/"],
    ["handler with another path component", "/zdocument/mail-1/docbuilder/next"],
    ["handler with a query", `${path}?token=harmless`],
    ["handler with a fragment", `${path}#x`],
    ["handler with a path parameter after it", `${path};v=1`],
    ["encoded first letter of prefix", "/%7adocument/mail-1/docbuilder"],
    ["uppercase hex of encoded prefix", "/%7Adocument/mail-1/docbuilder"],
    ["encoded middle letter of prefix", "/zdoc%75ment/mail-1/docbuilder"],
    ["every prefix letter encoded", "/%7a%64%6f%63%75%6d%65%6e%74/mail-1/docbuilder"],
    ["encoded slash after prefix", "/zdocument%2fmail-1/docbuilder"],
    ["encoded slash before handler", "/zdocument/mail-1%2fdocbuilder"],
    ["both slashes encoded", "/zdocument%2Fmail-1%2Fdocbuilder"],
    ["encoded first handler letter", "/zdocument/mail-1/%64ocbuilder"],
    ["encoded uppercase first handler letter", "/zdocument/mail-1/%44ocbuilder"],
    ["encoded middle handler letter", "/zdocument/mail-1/do%63builder"],
    ["several encoded handler letters", "/zdocument/mail-1/d%6Fcbuild%65r"],
    ["every handler letter encoded", "/zdocument/mail-1/%64%6f%63%62%75%69%6c%64%65%72"],
    ["double slash before prefix", "//zdocument/mail-1/docbuilder"],
    ["repeated slashes", "//zdocument//mail-1//docbuilder"],
    ["dot segment", "/zdocument/mail-1/./docbuilder"],
    ["encoded dot segment", "/zdocument/mail-1/%2e/docbuilder"],
    ["dot-dot segment", "/zdocument/mail-1/other/../docbuilder"],
    ["encoded dot-dot segment", "/zdocument/mail-1/other/%2E%2E/docbuilder"],
    ["leading dot-dot segment", "/other/../zdocument/mail-1/docbuilder"],
    ["encoded slash and dot-dot", "/zdocument/mail-1/other%2f..%2fdocbuilder"],
    ["encoded slash in server ID with dot-dot", "/zdocument/mail-1%2fextra/../docbuilder"],
    ["absolute request target", "http://mail.example.test/zdocument/mail-1/docbuilder"],
  ]) run(f, name, post(target, harmless, "hello"), cut, web);

  /* The fixed proxy blocks all methods and a prefix of the final component,
   * even though DocService registers only POST /docbuilder. These cases make
   * that cost visible. */
  run(f, "GET to the handler also resets", get(path), cut, web);
  run(f, "PUT to the handler also resets", req("PUT", path), cut, web);
  run(f, "a path normalized away after docbuilder also resets", get(`${path}/../web-apps/`), cut, web);
  run(f, "a search quoting both route pieces resets", get(`/search?q=${path}`), cut, web);
  run(f, "a Referer quoting both pieces resets", get("/zimbra/", `Referer: http://mail.example.test${path}\r\n`), cut, web);
  run(f, "a posted note quoting both pieces resets", post("/service/soap/", "Content-Type: text/plain\r\n", `See ${path}`), cut, web);
  run(f, "chunked body: path remains visible", post(path, "Transfer-Encoding: chunked\r\n", "5\r\nhello\r\n0\r\n\r\n"), cut, web);
  run(f, "compressed body: path remains visible", post(path, "Content-Encoding: gzip\r\n", "\x1f\x8b\x08"), cut, web);
  run(f, "second request on a connection", get("/zimbra/") + post(path, harmless, "hello"), cut, web);
  stream(f, "prefix and handler in separate complete segments", ["POST /zdocument/mail-1", "/docbuilder HTTP/1.1\r\nHost: t\r\n\r\n"], cut, web);
  stream(f, "handler 600 bytes after prefix", ["POST /zdocument/", "a".repeat(600), "/docbuilder HTTP/1.1\r\nHost: t\r\n\r\n"], cut, web);

  /* Routes Zimbra and its document client use at this same ingress. */
  for (const [name, target] of [
    ["webmail page", "/zimbra/"],
    ["modern webmail", "/modern/"],
    ["Briefcase item", "/home/jo@example.test/Briefcase/report.docx"],
    ["public Briefcase metadata", "/home/jo@example.test/?fmt=xml&list=339"],
    ["document editor page", "/service/extension/doc/12345"],
    ["document web-app assets", "/zdocument/mail-1/web-apps/apps/documenteditor/main/index.html"],
    ["document API scripts", "/zdocument/mail-1/web-apps/apps/api/documents/api.js"],
    ["document service websocket route", "/zdocument/mail-1/doc/123/c"],
    ["document healthcheck", "/zdocument/mail-1/healthcheck"],
    ["document result", "/zdocument/mail-1/printfile/123/output.docx"],
    ["document download", "/zdocument/mail-1/downloadfile/123"],
    ["spellchecker", "/zdocument/mail-1/spellchecker/check"],
    ["the nearest shorter handler path", "/zdocument/mail-1/docbuilde"],
    ["the name in another component", "/zdocument/mail-1/xdocbuilder"],
    ["different-case proxy prefix", "/Zdocument/mail-1/docbuilder"],
    ["double-encoded handler first letter", "/zdocument/mail-1/%2564ocbuilder"],
    ["plus before handler", "/zdocument/mail-1/+docbuilder"],
    ["semicolon before handler", "/zdocument/mail-1/;docbuilder"],
    ["handler split by an encoded slash", "/zdocument/mail-1/doc%2Fbuilder"],
    ["only handler name in query", "/zimbra/?next=/docbuilder"],
    ["only proxy name in query", "/zimbra/?next=/zdocument/mail-1/"],
  ]) run(f, name, get(target), "pass", web);
  run(f, "SOAP mail API", post("/service/soap/", "Content-Type: application/soap+xml\r\n", "<GetInfoRequest/>"), "pass", web);
  run(f, "document save API", post("/zdocument/mail-1/downloadas/123", "Content-Type: application/json\r\n", "{}"), "pass", web);
  run(f, "document upload API", post("/zdocument/mail-1/upload/123", "Content-Type: application/octet-stream\r\n", "ordinary file"), "pass", web);
  run(f, "mail attachment upload", post("/service/upload", "Content-Type: application/octet-stream\r\n", "ordinary file"), "pass", web);
  run(f, "nearby POST path", post("/zdocument/mail-1/docbuilde", harmless, "hello"), "pass", web);
  run(f, "unrelated body with only docbuilder", post("/service/soap/", "Content-Type: text/plain\r\n", "The docbuilder is disabled"), "pass", web);
  run(f, "another port", post(path, harmless, "hello"), "pass", { dport: 8080 });
  run(f, "port knob moves decision", post(path, harmless, "hello"), cut, { dport: 8080, knobs: { port: 8080 } });
}

/* The current kernel harness discovers this export from the cases file. */
export const kernel = async ({ withPolicy, carried, blocked, get, segs, pad, noise }) => {
  await withPolicy({}, async () => {
    await carried("Zimbra pages, SOAP, editor assets and a document result", [get("/zimbra/"), get("/service/soap/"), get("/service/extension/doc/123"), get("/zdocument/mail-1/web-apps/apps/documenteditor/main/index.html"), get("/zdocument/mail-1/printfile/123/output.docx")]);
    const attachment = noise(300_000);
    await carried("a 300 kB Zimbra attachment upload", segs(`POST /service/upload HTTP/1.1\r\nHost: t\r\nContent-Type: application/octet-stream\r\nContent-Length: ${attachment.length}\r\n\r\n${attachment}`));
    await blocked("POST /zdocument/mail-1/docbuilder", ["POST /zdocument/mail-1/docbuilder HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("the prefix split across TCP segments", ["POST /zdocu", "ment/mail-1/docbuilder HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("the handler name split across TCP segments", ["POST /zdocument/mail-1/docbuil", "der HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("percent-encoded letters split across TCP segments", ["POST /%7adocument/mail-1/%64ocbuil%", "64er HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("the handler more than 256 bytes after the prefix", [`POST /zdocument/${pad(600)}/docbuilder HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("the handler after 6 kB of server ID", [`POST /zdocument/`, ...segs(pad(6000)), `/docbuilder HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("after 12 kB of ordinary requests", [...Array.from({ length: 30 }, (_, i) => get(`/zimbra/page-${i}`, `X-Pad: ${pad(350)}\r\n`)), "POST /zdocument/mail-1/docbuilder HTTP/1.1\r\nHost: t\r\n\r\n"]);
  });
};

export const e2e = ({ url }) => [
  { name: "DocBuilder route", curl: ["-d", "hello", `${url}/zdocument/mail-1/docbuilder`], want: "cut" },
  { name: "encoded route", curl: ["--path-as-is", "-d", "hello", `${url}/%7adocument/mail-1/%64ocbuilder`], want: "cut" },
  { name: "document editor assets", curl: [`${url}/zdocument/mail-1/web-apps/apps/documenteditor/main/index.html`], want: "served" },
  { name: "SOAP mail API", curl: [`${url}/service/soap/`], want: "served" },
];
