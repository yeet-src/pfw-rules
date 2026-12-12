/* WP Rocket v3.24.1/v3.24.2 source registers rocket_beacon on WordPress
 * admin-ajax.php. WordPress 6.9 dispatches $_REQUEST['action']. Harmless
 * spellings below were checked against Debian PHP 8.4.28's request parser
 * (test/fixtures/wp-rocket-php-8.4.28-answers.json);
 * Most Apache 2.4/mod_php path spellings are those recorded for
 * cms/installers; the encoded slash is a conservative extra.
 * A packaged fixed WP Rocket server was not run. */
export const port = 80;

export default function ({ f, run, stream, req, get, post, readFileSync, root }) {
  const web = { dport: port }, cut = "rst(wp_rocket_beacon)";
  const base = "/wp-admin/admin-ajax.php";
  const form = (target = base, body = "action=rocket_beacon", extra = "") =>
    post(target, `Content-Type: application/x-www-form-urlencoded\r\nContent-Length: ${Buffer.byteLength(body, "latin1")}\r\n${extra}`, body);
  const mp = (disp = 'name="action"', value = "rocket_beacon", first = "") => {
    const body = `--B\r\n${first}Content-Disposition: form-data; ${disp}\r\n\r\n${value}\r\n--B--\r\n`;
    return post(base, `Content-Type: multipart/form-data; boundary=B\r\nContent-Length: ${Buffer.byteLength(body, "latin1")}\r\n`, body);
  };

  for (const [label, target] of [
    ["the ordinary WordPress AJAX path", base],
    ["a site in a subdirectory", "/blog/wp-admin/admin-ajax.php"],
    ["two slashes before the file", "/wp-admin//admin-ajax.php"],
    ["a dot segment", "/wp-admin/./admin-ajax.php"],
    ["a parent segment", "/wp-admin/x/../admin-ajax.php"],
    ["an encoded letter", "/wp-admin/%61dmin-ajax.php"],
    ["an encoded hyphen", "/wp-admin/admin%2dajax.php"],
    ["an encoded dot", "/wp-admin/admin-ajax%2ephp"],
    ["an encoded last letter", "/wp-admin/admin-ajax.ph%70"],
    ["conservative: an encoded slash", "/wp-admin%2fadmin-ajax.php"],
    ["path info after the script", "/wp-admin/admin-ajax.php/extra"],
    ["an absolute-form target", "http://example.test/wp-admin/admin-ajax.php"],
  ]) run(f, `POST ${label}`, form(target), cut, web);
  for (const [i, ch] of [..."admin-ajax.php"].entries()) {
    const encoded = `%${ch.charCodeAt(0).toString(16).toUpperCase()}`;
    run(f, `path character ${i} (${ch}) percent-encoded`, form(`/wp-admin/${"admin-ajax.php".slice(0, i)}${encoded}${"admin-ajax.php".slice(i + 1)}`), cut, web);
  }

  for (const [label, body] of [
    ["a plain field", "action=rocket_beacon"],
    ["the field name percent-encoded", "%61ction=rocket_beacon"],
    ["the whole field name percent-encoded", "%61%63%74%69%6f%6e=rocket_beacon"],
    ["the value's underscore encoded", "action=rocket%5fbeacon"],
    ["the value's o encoded in upper hex", "action=r%6Fcket_beacon"],
    ["several value letters encoded", "action=%72ock%65t_bea%63on"],
    ["a NUL after the name", "action%00x=rocket_beacon"],
    ["after another field", "x=one&action=rocket_beacon"],
    ["the last repeated action", "action=heartbeat&action=rocket_beacon"],
  ]) run(f, `form ${label}`, form(base, body), cut, web);
  for (const [i, ch] of [..."action"].entries()) {
    const encoded = `%${ch.charCodeAt(0).toString(16).toUpperCase()}`;
    run(f, `action name character ${i} (${ch}) percent-encoded`, form(base, `${"action".slice(0, i)}${encoded}${"action".slice(i + 1)}=rocket_beacon`), cut, web);
  }
  for (const [i, ch] of [..."rocket_beacon"].entries()) {
    const encoded = `%${ch.charCodeAt(0).toString(16).toUpperCase()}`;
    run(f, `action value character ${i} (${ch}) percent-encoded`, form(base, `action=${"rocket_beacon".slice(0, i)}${encoded}${"rocket_beacon".slice(i + 1)}`), cut, web);
  }

  for (const [label, target] of [
    ["a query action", `${base}?action=rocket_beacon`],
    ["an encoded query name", `${base}?%61ction=rocket_beacon`],
    ["an encoded query value", `${base}?action=rocket%5Fbeacon`],
    ["a NUL after a query name", `${base}?action%00x=rocket_beacon`],
    ["the last repeated query action", `${base}?action=heartbeat&action=rocket_beacon`],
  ]) run(f, label, form(target, "url=%2F"), cut, web);

  for (const [label, disp] of [
    ["a double-quoted multipart name", 'name="action"'],
    ["a bare multipart name", "name=action"],
    ["a single-quoted multipart name", "name='action'"],
    ["NAME in capitals", 'NAME="action"'],
    ["a leading space inside the name", 'name=" action"'],
    ["a raw NUL after the name", 'name="action\0x"'],
    ["another attribute after the name", 'name="action"; x=1'],
  ]) run(f, `multipart ${label}`, mp(disp), cut, web);

  // Each positive answer from the PHP 8.4.28 probe must be reset at the
  // WordPress AJAX path. The fixture says what PHP read; this asks the policy.
  const parser = JSON.parse(readFileSync(new URL("test/fixtures/wp-rocket-php-8.4.28-answers.json", root), "utf8"));
  for (const c of parser.cases.filter((c) => c.method === "POST" && c.request_action === "rocket_beacon")) {
    const target = c.target === "/" ? base : base + c.target.slice(1);
    const wire = req(c.method, target, `Content-Type: ${c.content_type}\r\nContent-Length: ${Buffer.byteLength(c.body, "latin1")}\r\n`, c.body);
    run(f, `PHP read ${c.name} as rocket_beacon`, wire, cut, web);
  }

  stream(f, "the field name and value in separate segments", [
    `POST ${base} HTTP/1.1\r\nHost: example.test\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n--B\r\nContent-Disposition: form-data; name="action"\r\n\r\n`,
    "rocket_beacon\r\n--B--\r\n",
  ], cut, web);
  stream(f, "an action after 6 kB of another field", [
    `POST ${base} HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nx=`,
    ...Array(5).fill("a".repeat(1200)), "&action=rocket_beacon",
  ], cut, web);
  stream(f, "a 6 kB pathname before the file", [
    "POST /wp-admin/", ...Array(5).fill("x/../" + "a".repeat(1195)), "/../admin-ajax.php HTTP/1.1\r\nHost: x\r\n\r\naction=rocket_beacon",
  ], cut, web);

  // PHP de-chunks this as rocket_beacon (recorded in the parser fixture).
  // The firewall sees the chunk framing between the halves: an explicit gap.
  run(f, "known gap: chunk framing splits the action value", req("POST", base,
    "Content-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n",
    "e\r\naction=rocket_\r\n6\r\nbeacon\r\n0\r\n\r\n"), "pass", web);

  // The broad connection tokens deliberately carry these costs too.
  run(f, "cost: a value that begins with rocket_beacon", form(base, "action=rocket_beacon_extra"), cut, web);
  run(f, "cost: the first repeated query action is beacon", form(`${base}?action=rocket_beacon&action=heartbeat`, "x=1"), cut, web);
  run(f, "cost: JSON mentioning the four tokens", post(base, "Content-Type: application/json\r\n", '{"action":"rocket_beacon"}'), cut, web);
  stream(f, "cost: tokens spread over two keep-alive requests", [form(base, "action=heartbeat"), form("/api/upload", "note=rocket_beacon")], cut, web);

  for (const [label, data] of [
    ["the front page", get("/")],
    ["a post", get("/2026/12/hello-world/")],
    ["the WordPress dashboard", get("/wp-admin/")],
    ["the REST API", get("/wp-json/wp/v2/posts")],
    ["a cached stylesheet", get("/wp-content/cache/min/1/style.css")],
    ["the beacon script", get("/wp-content/plugins/wp-rocket/assets/js/wpr-beacon.min.js")],
    ["an ordinary heartbeat", form(base, "action=heartbeat")],
    ["the beacon status check", form(base, "action=rocket_check_beacon")],
    ["another action on the same path", form(base, "action=upload-attachment")],
    ["the same action on another path", form("/wp-admin/admin-post.php")],
    ["the same action with GET", get(`${base}?action=rocket_beacon`)],
    ["the same action with HEAD", req("HEAD", `${base}?action=rocket_beacon`)],
    ["a value with a plus instead of underscore", form(base, "action=rocket+beacon")],
    ["a field with a leading plus", form(base, "+action=rocket_beacon")],
    ["a field with a trailing encoded space", form(base, "action%20=rocket_beacon")],
    ["a double-encoded value", form(base, "action=rocket%255Fbeacon")],
    ["an XML body is not a PHP form", post(base, "Content-Type: application/xml\r\n", "<action>rocket_beacon</action>")],
    ["the route in another case", form("/wp-admin/ADMIN-AJAX.PHP")],
    ["a semicolon after the script", form(`${base};x=1`)],
    ["the same action on another port", form(base)],
    ["an AJAX filename with another suffix", form(`${base}.txt`)],
    ["an ordinary AJAX upload", mp('name="action"', "upload-attachment", `Content-Disposition: form-data; name="file"; filename="a.jpg"\r\nContent-Type: image/jpeg\r\n\r\nnot-php\r\n--B\r\n`)],
    ["JSON body is not a PHP form", post("/wp-json/wp/v2/posts", "Content-Type: application/json\r\n", '{"title":"rocket_beacon action"}')],
    ["a text upload", post("/wp-admin/async-upload.php", "Content-Type: text/plain\r\n", "rocket_beacon action")],
  ]) run(f, label, data, "pass", label === "the same action on another port" ? { dport: 8080 } : web);
}

export const e2e = ({ url }) => [
  { name: "a form beacon", curl: ["-d", "action=rocket_beacon", `${url}/wp-admin/admin-ajax.php`], want: "cut" },
  { name: "an encoded beacon action", curl: ["-d", "%61ction=rocket%5Fbeacon", `${url}/wp-admin/admin-ajax.php`], want: "cut" },
  { name: "a multipart beacon", curl: ["-F", "action=rocket_beacon", `${url}/wp-admin/admin-ajax.php`], want: "cut" },
  { name: "an ordinary heartbeat", curl: ["-d", "action=heartbeat", `${url}/wp-admin/admin-ajax.php`], want: "served" },
  { name: "a page", curl: [`${url}/`], want: "served" },
];

/* In the kernel: test/kernel.mjs loads the policy into the real program and
 * sends these over loopback TCP, each chunk a segment of its own. */
export async function kernel({ withPolicy, carried, blocked, get, segs, pad, upload }) {
  await withPolicy({}, async () => {
    const beacon = (body = "action=rocket_beacon") => `POST /wp-admin/admin-ajax.php HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: ${body.length}\r\n\r\n${body}`;
    await carried("WordPress pages and ordinary AJAX", [get("/"), get("/wp-admin/"), beacon("action=heartbeat"), beacon("action=rocket_check_beacon")]);
    await carried("an ordinary 300 kB upload", segs(upload(300_000)));
    await blocked("WP Rocket's beacon action", [beacon()]);
    await blocked("the script name split across two TCP segments", [`POST /wp-admin/admin-aj`, `ax.php HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 20\r\n\r\naction=rocket_beacon`]);
    await blocked("the action name and value split across TCP segments", [`POST /wp-admin/admin-ajax.php HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 20\r\n\r\nact`, `ion=rocket_bea`, `con`]);
    await blocked("action after 6 kB of an earlier value", [`POST /wp-admin/admin-ajax.php HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 6023\r\n\r\nx=`, ...segs(pad(6000)), `&action=rocket_beacon`]);
    await blocked("after 12 kB of ordinary requests", [...Array.from({ length: 30 }, (_, i) => get(`/post/${i}`, `X-Pad: ${pad(350)}\r\n`)), beacon()]);
  });
}
