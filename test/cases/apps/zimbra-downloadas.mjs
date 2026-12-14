/* Route and command dispatch: zm-onlyoffice zimbra-10.1.17 and
 * zimbra-10.1.21, DocService/sources/server.js:238 and
 * DocService/sources/canvasservice.js:1313-14,1361-67.
 * Public proxy: zm-nginx-conf dcdfd49171fd,
 * conf/nginx/nginx.conf.onlyoffice.common.template:50-63.
 * URI normalization: nginx release-1.26.3,
 * src/http/ngx_http_parse.c:1245-1591. Complete Zimbra was not run. */
export const port = 80;

export default function ({ f, run, stream, get, post, req }) {
  const web = { dport: port };
  const cut = "rst(zimbra_downloadas)";
  const path = "/zdocument/mail-1/downloadas/ignored";
  const body = "ordinary document bytes";
  const save = (target) => post(target, "Content-Type: application/octet-stream\r\n", body);
  const hex = (c, upper = false) => `%${c.charCodeAt(0).toString(16).padStart(2, "0")[upper ? "toUpperCase" : "toLowerCase"]()}`;
  const blocked = (name, target, method = "POST") => run(f, name, req(method, target), cut, web);
  const carried = (name, data) => run(f, name, data, "pass", web);

  blocked("ordinary DownloadAs save route", path);
  blocked("savefromorigin uses the same route", `${path}?cmd=${encodeURIComponent(JSON.stringify({ c: "savefromorigin" }))}`);
  blocked("save uses the same route", `${path}?cmd=${encodeURIComponent(JSON.stringify({ c: "save" }))}`);
  blocked("upper-case route, Express default insensitive routing", "/zdocument/mail-1/DOWNLOADAS/ignored");
  blocked("mixed-case route", "/zdocument/mail-1/DownLoadAs/ignored");
  blocked("route with a query", `${path}?token=harmless`);
  blocked("route with a long query", `${path}?x=${"a".repeat(600)}`);
  blocked("route with a fragment that NGINX removes", `${path}#tag`);
  blocked("encoded slash after zdocument", "/zdocument%2fmail-1/downloadas/ignored");
  blocked("encoded slash before handler", "/zdocument/mail-1%2fdownloadas/ignored");
  blocked("encoded uppercase slash before handler", "/zdocument/mail-1%2Fdownloadas/ignored");
  blocked("encoded first zdocument letter", "/%7adocument/mail-1/downloadas/ignored");
  blocked("encoded middle zdocument letter", "/zdoc%75ment/mail-1/downloadas/ignored");
  blocked("all zdocument letters encoded", "/%7a%64%6f%63%75%6d%65%6e%74/mail-1/downloadas/ignored");
  blocked("double slash before zdocument", "//zdocument/mail-1/downloadas/ignored");
  blocked("repeated slashes in path", "//zdocument//mail-1//downloadas/ignored");
  blocked("dot segment before handler", "/zdocument/mail-1/./downloadas/ignored");
  blocked("encoded dot segment before handler", "/zdocument/mail-1/%2e/downloadas/ignored");
  blocked("dot-dot segment before handler", "/zdocument/mail-1/other/../downloadas/ignored");
  blocked("encoded dot-dot segment before handler", "/zdocument/mail-1/other/%2E%2E/downloadas/ignored");
  blocked("dot-dot before zdocument", "/other/../zdocument/mail-1/downloadas/ignored");
  blocked("absolute request target", "http://mail.example.test/zdocument/mail-1/downloadas/ignored");
  blocked("different server ID", "/zdocument/doc-2/downloadas/ignored");
  blocked("long server ID", `/zdocument/${"a".repeat(400)}/downloadas/ignored`);
  run(f, "chunked document body leaves the path visible", post(path, "Transfer-Encoding: chunked\r\n", "4\r\ntest\r\n0\r\n\r\n"), cut, web);
  run(f, "compressed document body leaves the path visible", post(path, "Content-Encoding: gzip\r\n", "\x1f\x8b\x08"), cut, web);

  // NGINX decodes a name byte once and Express routes the result in any case.
  for (const [word, prefix, suffix] of [
    ["downloadas", "/zdocument/mail-1/", "/ignored"],
    ["DOWNLOADAS", "/zdocument/mail-1/", "/ignored"],
  ]) {
    for (let i = 0; i < word.length; i++)
      blocked(`${word} byte ${i + 1} percent encoded`, prefix + word.slice(0, i) + hex(word[i], i % 2 === 0) + word.slice(i + 1) + suffix);
    blocked(`${word} fully percent encoded`, prefix + [...word].map(c => hex(c, true)).join("") + suffix);
  }

  // The rule intentionally costs these requests although the handler does
  // not use every one: it blocks the route prefix, irrespective of command.
  run(f, "GET to DownloadAs also resets", get(path), cut, web);
  blocked("PUT to DownloadAs also resets", path, "PUT");
  blocked("DownloadAs prefix with a suffix also resets", "/zdocument/mail-1/downloadas-extra/ignored");
  blocked("path parameter on the handler also resets", "/zdocument/mail-1/downloadas;v=1/ignored");
  run(f, "search quoting both path parts also resets", get(`/search?q=${path}`), cut, web);
  run(f, "Referer quoting the route also resets", get("/zimbra/", `Referer: http://mail.example.test${path}\r\n`), cut, web);
  run(f, "posted note quoting the route also resets", post("/service/soap/", "Content-Type: text/plain\r\n", `See ${path}`), cut, web);
  run(f, "second request on a connection", get("/zimbra/") + save(path), cut, web);
  stream(f, "prefix and handler in separate complete segments", ["POST /zdocument/mail-1", "/downloadas/ignored HTTP/1.1\r\nHost: t\r\n\r\n"], cut, web);
  stream(f, "handler more than 256 bytes after prefix", ["POST /zdocument/", "a".repeat(600), "/downloadas/ignored HTTP/1.1\r\nHost: t\r\n\r\n"], cut, web);

  // Mail, editor and document routes on the same public port.
  for (const [name, target] of [
    ["webmail", "/zimbra/"],
    ["modern webmail", "/modern/"],
    ["Briefcase document", "/home/jo@example.test/Briefcase/report.docx"],
    ["public Briefcase metadata", "/home/jo@example.test/?fmt=xml&list=339"],
    ["document editor page", "/service/extension/doc/12345"],
    ["document editor asset", "/zdocument/mail-1/web-apps/apps/documenteditor/main/index.html"],
    ["document API script", "/zdocument/mail-1/web-apps/apps/api/documents/api.js"],
    ["document websocket", "/zdocument/mail-1/doc/123/c"],
    ["document healthcheck", "/zdocument/mail-1/healthcheck"],
    ["document result", "/zdocument/mail-1/printfile/123/output.pdf"],
    ["document download", "/zdocument/mail-1/downloadfile/123"],
    ["spellchecker", "/zdocument/mail-1/spellchecker/check"],
    ["savefile neighbour", "/zdocument/mail-1/savefile/123"],
    ["shorter handler neighbour", "/zdocument/mail-1/downloada/ignored"],
    ["different final handler letter", "/zdocument/mail-1/downloadat/ignored"],
    ["handler in another component", "/zdocument/mail-1/xdownloadas/ignored"],
    ["different-case proxy prefix", "/Zdocument/mail-1/downloadas/ignored"],
    ["double-encoded handler letter", "/zdocument/mail-1/%2564ownloadas/ignored"],
    ["plus before handler", "/zdocument/mail-1/+downloadas/ignored"],
    ["semicolon before handler", "/zdocument/mail-1/;downloadas/ignored"],
    ["only handler in query", "/zimbra/?next=/downloadas/ignored"],
    ["only proxy name in query", "/zimbra/?next=/zdocument/mail-1/"],
  ]) carried(name, get(target));
  carried("SOAP mail API", post("/service/soap/", "Content-Type: application/soap+xml\r\n", "<GetInfoRequest/>"));
  carried("OnlyOffice conversion API", post("/zdocument/mail-1/ConvertService.ashx", "Content-Type: application/xml\r\n", "<ConvertRequest/>"));
  carried("document savefile API", post("/zdocument/mail-1/savefile/123", "Content-Type: application/octet-stream\r\n", body));
  carried("document upload API", post("/zdocument/mail-1/upload/123", "Content-Type: application/octet-stream\r\n", body));
  carried("mail attachment upload", post("/service/upload", "Content-Type: application/octet-stream\r\n", body));
  carried("a note with only the handler word", post("/service/soap/", "Content-Type: text/plain\r\n", "downloadas is disabled"));
  carried("a note with only the proxy word", post("/service/soap/", "Content-Type: text/plain\r\n", "zdocument is available"));
  run(f, "another port", save(path), "pass", { dport: 8080 });
  run(f, "port knob moves decision", save(path), cut, { dport: 8080, knobs: { port: 8080 } });
}

export const e2e = ({ url }) => [
  { name: "DownloadAs route", curl: ["-d", "ordinary", `${url}/zdocument/mail-1/downloadas/ignored`], want: "cut" },
  { name: "encoded DownloadAs route", curl: ["--path-as-is", "-d", "ordinary", `${url}/%7adocument/mail-1/%64ownloadas/ignored`], want: "cut" },
  { name: "document result", curl: [`${url}/zdocument/mail-1/printfile/123/output.pdf`], want: "served" },
  { name: "SOAP mail API", curl: [`${url}/service/soap/`], want: "served" },
];

export async function kernel({ withPolicy, carried, blocked, get, segs, pad, noise }) {
  await withPolicy({}, async () => {
    await carried("Zimbra pages, editor assets, document result and savefile", [get("/zimbra/"), get("/service/extension/doc/123"), get("/zdocument/mail-1/web-apps/apps/documenteditor/main/index.html"), get("/zdocument/mail-1/printfile/123/output.pdf"), get("/zdocument/mail-1/savefile/123")]);
    const attachment = noise(300_000);
    await carried("a 300 kB mail attachment upload", segs(`POST /service/upload HTTP/1.1\r\nHost: t\r\nContent-Length: ${attachment.length}\r\n\r\n${attachment}`));
    await blocked("POST DownloadAs", ["POST /zdocument/mail-1/downloadas/ignored HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("the prefix split across segments", ["POST /zdocu", "ment/mail-1/downloadas/ignored HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("the handler split across segments", ["POST /zdocument/mail-1/down", "loadas/ignored HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("encoded handler split across segments", ["POST /%7adocument/mail-1/%64own%", "6coadas/ignored HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("handler 600 bytes after proxy prefix", [`POST /zdocument/${pad(600)}/downloadas/ignored HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("handler after 6 kB of server ID", ["POST /zdocument/", ...segs(pad(6000)), "/downloadas/ignored HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("after 12 kB of ordinary requests", [...Array.from({ length: 30 }, (_, i) => get(`/zimbra/page-${i}`, `X-Pad: ${pad(350)}\r\n`)), get("/zdocument/mail-1/downloadas/ignored")]);
  });
}
