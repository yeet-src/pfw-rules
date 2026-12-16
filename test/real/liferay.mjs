/* Ask fixed Liferay DXP 2025.Q1.5 which direct JSP routes it serves.
 *
 *   docker run -d -p 127.0.0.1:8080:8080 liferay/dxp@sha256:bd5c2d17cef31cb5d15b498eb4a0bc193f319c75169ba25ed498ac43636bfe4a
 *   PFW_CORE=../pfw-core node test/real/liferay.mjs 8080
 *
 * Every request is harmless: parameters contain only a URL on
 * example.invalid, and generated requests use HEAD with no body.
 */
import { send, status, check, finish, until } from "./lib.mjs";

const port = Number(process.argv[2] ?? 8080);
const policy = "apps/liferay-direct-jsp-xss.pfc";
const icon = "/o/marketplace-app-manager-web/icon.jsp";
const caption = "/o/blogs-web/blogs/entry_cover_image_caption.jsp";
function bytes(method, target, headers = "", body = "", chunked = false) {
  return method + " " + target + " HTTP/1.1\r\nHost: 127.0.0.1:" + port +
    "\r\nConnection: close\r\n" + headers +
    (body && !chunked ? "Content-Length: " + Buffer.byteLength(body, "latin1") + "\r\n" : "") +
    "\r\n" + body;
}
const ask = (method, target, headers = "", body = "", chunked = false) =>
  send(port, bytes(method, target, headers, body, chunked));
const head = async (target) => status(await ask("HEAD", target));
const iconValue = "https://example.invalid/pfw-icon.svg";
const captionValue = "https://example.invalid/pfw-caption.svg";
const iconQuery = "?iconURL=" + encodeURIComponent(iconValue);
const captionQuery = "?coverImageURL=" + encodeURIComponent(captionValue);
function renderedValue(reply, kind, value) {
  const body = reply.toString("latin1");
  return status(reply) === 200 && body.includes(kind === "icon" ?
    'src="' + value + '"' : "background-image: url(" + value + ")");
}
async function renders(target, kind) {
  const iconKind = kind === "icon";
  const reply = await ask("GET", target + (iconKind ? iconQuery : captionQuery));
  return renderedValue(reply, kind, iconKind ? iconValue : captionValue);
}

if (!(await until(async () => (await head("/")) === 200, 180))) {
  console.error("no fixed Liferay answering on :" + port);
  process.exit(2);
}

const long = "a".repeat(300);
const tooLong = "a".repeat(6000);
const routes = [
  ["icon direct", icon, 200],
  ["icon encoded first letters", "/o/%6darketplace-app-manager-web/%69con.jsp", 200],
  ["icon encoded hyphen and dot", "/o/marketplace%2dapp-manager-web/icon%2ejsp", 200],
  ["icon context path parameter", "/o/marketplace-app-manager-web;x=1/icon.jsp", 200],
  ["icon page path parameter", "/o/marketplace-app-manager-web/icon.jsp;x=1", 200],
  ["icon repeated slash", "/o//marketplace-app-manager-web//icon.jsp", 200],
  ["icon dot segment", "/o/./marketplace-app-manager-web/icon.jsp", 200],
  ["icon parent segment", "/o/x/../marketplace-app-manager-web/icon.jsp", 200],
  ["icon after 300 path bytes", "/o/" + long + "/../marketplace-app-manager-web/icon.jsp", 200],
  ["icon twice encoded context", "/o/%256darketplace-app-manager-web/icon.jsp", 404],
  ["icon twice encoded dot", "/o/marketplace-app-manager-web/icon%252ejsp", 404],
  ["icon upper case", "/o/MARKETPLACE-APP-MANAGER-WEB/ICON.JSP", 404],
  ["icon plus prefix", "/o/marketplace-app-manager-web/+icon.jsp", 404],
  ["icon space prefix", "/o/marketplace-app-manager-web/%20icon.jsp", 404],
  ["icon tab prefix", "/o/marketplace-app-manager-web/%09icon.jsp", 404],
  ["icon NUL prefix", "/o/marketplace-app-manager-web/%00icon.jsp", 400],
  ["icon encoded slash", "/o/marketplace-app-manager-web/%2Ficon.jsp", 400],
  ["icon extra segment", "/o/marketplace-app-manager-web/icon.jsp/extra", 404],
  ["icon path parameter too long", "/o/marketplace-app-manager-web;" + tooLong + "/icon.jsp", 414],
  ["caption direct", caption, 200],
  ["caption encoded first letters", "/o/%62logs-web/blogs/%65ntry_cover_image_caption.jsp", 200],
  ["caption encoded underscore and dot", "/o/blogs-web/blogs/entry%5fcover_image_caption%2ejsp", 200],
  ["caption context path parameter", "/o/blogs-web;x=1/blogs/entry_cover_image_caption.jsp", 200],
  ["caption page path parameter", "/o/blogs-web/blogs/entry_cover_image_caption.jsp;x=1", 200],
  ["caption repeated slash", "/o//blogs-web//blogs/entry_cover_image_caption.jsp", 200],
  ["caption dot segment", "/o/blogs-web/./blogs/entry_cover_image_caption.jsp", 200],
  ["caption parent segment", "/o/x/../blogs-web/blogs/entry_cover_image_caption.jsp", 200],
  ["caption after 300 path bytes", "/o/" + long + "/../blogs-web/blogs/entry_cover_image_caption.jsp", 200],
  ["caption twice encoded context", "/o/%2562logs-web/blogs/entry_cover_image_caption.jsp", 404],
  ["caption twice encoded underscore", "/o/blogs-web/blogs/entry%255fcover_image_caption.jsp", 404],
  ["caption upper case", "/o/BLOGS-WEB/blogs/ENTRY_COVER_IMAGE_CAPTION.JSP", 404],
  ["caption plus prefix", "/o/blogs-web/blogs/+entry_cover_image_caption.jsp", 404],
  ["caption space prefix", "/o/blogs-web/blogs/%20entry_cover_image_caption.jsp", 404],
  ["caption tab prefix", "/o/blogs-web/blogs/%09entry_cover_image_caption.jsp", 404],
  ["caption NUL prefix", "/o/blogs-web/blogs/%00entry_cover_image_caption.jsp", 400],
  ["caption encoded slash", "/o/blogs-web/blogs/%2Fentry_cover_image_caption.jsp", 400],
  ["caption extra segment", "/o/blogs-web/blogs/entry_cover_image_caption.jsp/extra", 404],
  ["caption path parameter too long", "/o/blogs-web;" + tooLong + "/blogs/entry_cover_image_caption.jsp", 414],
];

console.log("Fixed DXP route answers");
for (const [name, path, expected] of routes) {
  const got = await head(path);
  const rendered = expected === 200 ? await renders(path, name.startsWith("icon") ? "icon" : "caption") : false;
  check(name, got === expected && (expected !== 200 || rendered),
    "HTTP " + got + ", expected " + expected + (expected === 200 ? ", target JSP " + rendered : ""));
}
check("semicolon before icon is another 200 page", !(await renders("/o/marketplace-app-manager-web/;icon.jsp", "icon")));
check("semicolon before caption is another 200 page", !(await renders("/o/blogs-web/blogs/;entry_cover_image_caption.jsp", "caption")));

/* Query, form and multipart fields are read; JSON and headers are not.
 * The first repeated value wins, and query values precede body values.
 * The policy resets the route regardless of where a parameter arrives. */
console.log("\nFixed DXP parameter answers");
for (const [name, path, key] of [["icon", icon, "iconURL"], ["caption", caption, "coverImageURL"]]) {
  const value = "https://example.invalid/pfw-" + name + ".svg";
  const form = key + "=" + encodeURIComponent(value);
  const other = key + "=https%3A%2F%2Fexample.invalid%2Fother.svg";
  const mp = '--B\r\nContent-Disposition: form-data; name="' + key + '"\r\n\r\n' + value + '\r\n--B--\r\n';
  const chunk = Buffer.byteLength(form, "latin1").toString(16) + "\r\n" + form + "\r\n0\r\n\r\n";
  const tests = [
    ["query", "GET", path + "?" + form, "", "", false, true],
    ["form", "POST", path, "Content-Type: application/x-www-form-urlencoded\r\n", form, false, true],
    ["multipart", "POST", path, "Content-Type: multipart/form-data; boundary=B\r\n", mp, false, true],
    ["chunked form", "POST", path, "Content-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n", chunk, true, true],
    ["JSON body", "POST", path, "Content-Type: application/json\r\n", JSON.stringify({ [key]: value }), false, false],
    ["header", "GET", path, key + ": " + value + "\r\n", "", false, false],
    ["first repeated value", "GET", path + "?" + form + "&" + other, "", "", false, true],
    ["second repeated value", "GET", path + "?" + other + "&" + form, "", "", false, false],
    ["query before body", "POST", path + "?" + form, "Content-Type: application/x-www-form-urlencoded\r\n", other, false, true],
    ["body after query", "POST", path + "?" + other, "Content-Type: application/x-www-form-urlencoded\r\n", form, false, false],
  ];
  for (const [kind, method, target, headers, body, chunked, expected] of tests) {
    const reply = await ask(method, target, headers, body, chunked);
    const read = renderedValue(reply, name, value);
    check(name + " " + kind, read === expected, "HTTP " + status(reply) + ", marker " + read);
  }
}

if (process.env.FUZZ !== "0") {
  const { differ, pathWays } = await import("./fuzz.mjs");
  const groups = [
    ["marketplace context", "marketplace-app-manager-web", "icon", (s) => "/o/" + s + "/icon.jsp"],
    ["icon page", "icon.jsp", "icon", (s) => "/o/marketplace-app-manager-web/" + s],
    ["blogs context", "blogs-web", "caption", (s) => "/o/" + s + "/blogs/entry_cover_image_caption.jsp"],
    ["caption page", "entry_cover_image_caption.jsp", "caption", (s) => "/o/blogs-web/blogs/" + s],
  ];
  const n = Number(process.env.FUZZ ?? 1500);
  const seed = Number(process.env.SEED ?? 20261217);
  for (const [i, [name, plain, kind, path]] of groups.entries()) {
    const out = await differ({
      policy, plain, n, seed: seed + i, opts: { dport: 8080 }, extraWays: pathWays,
      places: [{ name, reads: async (s) => renders(path(s), kind),
        bytes: (s) => bytes("GET", path(s) + (kind === "icon" ? iconQuery : captionQuery)) }],
    });
    check(name + ": no accepted spelling passes", out.missed.length === 0, out.missed.length + " missed");
  }
}
finish();
