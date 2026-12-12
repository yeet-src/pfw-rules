/* The path spellings are ones Tomcat 9.0 served the same resource for (see
 * tomcatSpellings in the harness). */
export const port = 8080;

export default function ({ f, run, stream, ok, progs, bytes, show, root, readFileSync, req, get, post, part, multipart, B, tomcatSpellings }) {
  const web = { dport: port };
  const call = `<?xml version="1.0"?><methodCall><methodName>blogger.getUsersBlogs</methodName></methodCall>`;
  for (const t of tomcatSpellings("roller-services", "xmlrpc")) run(f, `POST ${t}`, post(t, "Content-Type: text/xml\r\n", call), "rst(roller_xmlrpc)", web);
  run(f, "second request on a keep-alive connection", get("/roller/") + post("/roller-services/xmlrpc", "", call), "rst(roller_xmlrpc)", web);
  stream(f, "the two segments of the path 5 kB and four packets apart", [`POST /roller-services;`, ...Array(4).fill("a".repeat(1250)), `/xmlrpc HTTP/1.1\r\nHost: x\r\n\r\n`], "rst(roller_xmlrpc)", web);
  run(f, "front page", get("/roller/"), "pass", web);
  run(f, "a weblog entry", get("/roller/myblog/entry/hello-world"), "pass", web);
  run(f, "the Atom service", get("/roller-services/app"), "pass", web);
  run(f, "a comment", post("/roller/myblog/entry/hello", "Content-Type: application/x-www-form-urlencoded\r\n", "name=jo&content=nice+post"), "pass", web);
  run(f, "another port", post("/roller-services/xmlrpc", "", call), "pass", { dport: 80 });
  run(f, "port knob", post("/roller-services/xmlrpc", "", call), "rst(roller_xmlrpc)", { dport: 80, knobs: { port: 80 } });
}

/* Sent through a firewall enforcing this policy with `pfw apply -f` (test/e2e.mjs). */
export const e2e = ({ url }) => [
  { name: "POST /roller-services/xmlrpc", curl: ["-H", "Content-Type: text/xml", "-d", "<methodCall/>", `${url}/roller-services/xmlrpc`], want: "cut" },
  { name: "the same path, spelled the way Tomcat also accepts", curl: ["-d", "<methodCall/>", `${url}/roller%2dservices;a=b//xmlrp%63`], want: "cut" },
  { name: "a weblog entry", curl: [`${url}/roller/myblog/entry/hello-world`], want: "served" },
];

/* In the kernel: test/kernel.mjs loads the policy into the real program and
 * sends these over loopback TCP, each chunk a segment of its own. */
export async function kernel({ withPolicy, carried, blocked, get, segs, pad }) {
  await withPolicy({}, async () => {
    await carried("ordinary pages on a keep-alive connection", [get("/roller/"), get("/roller/myblog/entry/hello-world"), get("/roller-services/app")]);
    await blocked("POST /roller-services/xmlrpc", [`POST /roller-services/xmlrpc HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("the path split mid-word across segments", [`POST /roller-serv`, `ices/xml`, `rpc HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("percent-encoded letters and a path parameter", [`POST /roller%2dservices;a=b/xmlrp%63 HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("the two segments 6 kB of path parameter apart", [`POST /roller-services;`, ...segs(pad(6000)), `/xmlrpc HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("after 12 kB of ordinary requests on the connection", [...Array.from({ length: 30 }, (_, i) => get(`/roller/myblog/entry/post-${i}`, `X-Pad: ${pad(350)}\r\n`)), `POST /roller-services/xmlrpc HTTP/1.1\r\nHost: t\r\n\r\n`]);
  });
}
