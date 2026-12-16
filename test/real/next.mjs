/* Ask fixed Next.js 15.2.3 what its Node HTTP parser accepts as the internal
 * header name. The API route reports rawHeaders; middleware independently
 * reports whether the fixed release removed the field before it ran.
 * All requests use the harmless value `probe`, never a recursion value.
 *
 *   npm install --prefix test/real/next-app --no-audit --no-fund
 *   npm run build --prefix test/real/next-app
 *   npm run start --prefix test/real/next-app
 *   PFW_CORE=/tmp/pfw-core node test/real/next.mjs 3100
 */
import { send, status, check, finish, until } from "./lib.mjs";

const port = Number(process.argv[2] ?? 3100);
const name = "x-middleware-subrequest";
const raw = (field, { method = "GET", body = "", target = "/api/probe" } = {}) =>
  `${method} ${target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n${field}${body && !/transfer-encoding:/i.test(field) ? `Content-Length: ${Buffer.byteLength(body, "latin1")}\r\n` : ""}\r\n${body}`;
const ask = async (field, opts) => send(port, raw(field, opts));
const header = (out, key) => out.toString("latin1").match(new RegExp(`^${key}: ([^\\r\\n]+)`, "im"))?.[1] ?? "";
const read = async (field, opts) => header(await ask(field, opts), "x-raw-header-seen") === "present";

if (!(await until(async () => status(await ask("")) === 200))) {
  console.error(`no fixed Next.js 15.2.3 probe answering on :${port}`);
  process.exit(2);
}
console.log("Next.js 15.2.3 rawHeaders and middleware, harmless values only");
check("ordinary API route served", status(await ask("")) === 200);
check("ordinary page served", status(await ask("", { target: "/" })) === 200);
for (const [label, field] of [
  ["lower case", `${name}: probe\r\n`],
  ["title case", "X-Middleware-Subrequest: probe\r\n"],
  ["upper case", "X-MIDDLEWARE-SUBREQUEST: probe\r\n"],
  ["mixed case", "x-Middleware-SUBRequest: probe\r\n"],
  ["empty value", `${name}:\r\n`],
  ["no space after colon", `${name}:probe\r\n`],
  ["tab after colon", `${name}:\tprobe\r\n`],
  ["three spaces after colon", `${name}:   probe\r\n`],
  ["duplicate", `${name}: probe\r\n${name}: other\r\n`],
  ["after another field", `X-Pad: ${"a".repeat(300)}\r\n${name}: probe\r\n`],
]) check(label + " is parsed", await read(field));
for (const [label, field, want] of [
  ["space before colon", `${name} : probe\r\n`, 400],
  ["tab before colon", `${name}\t: probe\r\n`, 400],
  ["folded value", `${name}:\r\n probe\r\n`, 400],
  ["bare LF", `${name}: probe\n`, 400],
]) check(label + " is refused", status(await ask(field)) === want);
for (const [label, field] of [
  ["underscores", "x_middleware_subrequest: probe\r\n"],
  ["longer name", `${name}-extra: probe\r\n`],
  ["nearby id name", `${name}-id: probe\r\n`],
  ["missing letter", "x-middleware-subreques: probe\r\n"],
]) check(label + " is another field", !(await read(field)));
check("fixed middleware strips the external field", header(await ask(`${name}: probe\r\n`, { target: "/" }), "x-probe-seen") === "absent");
check("ordinary request passes fixed middleware", header(await ask("", { target: "/" }), "x-probe-seen") === "absent");
check("chunked body still allows the header", await read(`Transfer-Encoding: chunked\r\n${name}: probe\r\n`, { method: "POST", body: "2\r\n{}\r\n0\r\n\r\n" }));
check("query parameter is not the header", !(await read("", { target: `/api/probe?${name}=probe` })));
check("form field is not the header", !(await read("Content-Type: application/x-www-form-urlencoded\r\n", { method: "POST", body: `${name}=probe` })));
check("multipart field is not the header", !(await read("Content-Type: multipart/form-data; boundary=B\r\n", { method: "POST", body: `--B\r\nContent-Disposition: form-data; name=\"${name}\"\r\n\r\nprobe\r\n--B--\r\n` })));

if (process.env.FUZZ !== "0") {
  const { differ } = await import("./fuzz.mjs");
  const out = await differ({
    policy: "runtimes/next-middleware-subrequest.pfc", plain: name,
    n: Number(process.env.FUZZ ?? 4000), seed: Number(process.env.SEED ?? 20261216),
    opts: { dport: 3000 },
    places: [
      { name: "first header", reads: async (s) => read(`${s}: probe\r\n`), bytes: (s) => raw(`${s}: probe\r\n`) },
      { name: "after cookie", reads: async (s) => read(`Cookie: session=abc\r\n${s}: probe\r\n`), bytes: (s) => raw(`Cookie: session=abc\r\n${s}: probe\r\n`) },
      { name: "after padding", reads: async (s) => read(`X-Pad: ${"a".repeat(300)}\r\n${s}: probe\r\n`), bytes: (s) => raw(`X-Pad: ${"a".repeat(300)}\r\n${s}: probe\r\n`) },
      { name: "query", reads: async (s) => read("", { target: `/api/probe?${s}=probe` }), bytes: (s) => raw("", { target: `/api/probe?${s}=probe` }) },
      { name: "form field", reads: async (s) => read("Content-Type: application/x-www-form-urlencoded\r\n", { method: "POST", body: `${s}=probe` }), bytes: (s) => raw("Content-Type: application/x-www-form-urlencoded\r\n", { method: "POST", body: `${s}=probe` }) },
      { name: "multipart field", reads: async (s) => read("Content-Type: multipart/form-data; boundary=B\r\n", { method: "POST", body: `--B\r\nContent-Disposition: form-data; name=\"${s}\"\r\n\r\nprobe\r\n--B--\r\n` }), bytes: (s) => raw("Content-Type: multipart/form-data; boundary=B\r\n", { method: "POST", body: `--B\r\nContent-Disposition: form-data; name=\"${s}\"\r\n\r\nprobe\r\n--B--\r\n` }) },
    ],
  });
  check("no accepted spelling gets past the policy", out.missed.length === 0, `${out.missed.length} missed`);
}
finish();
