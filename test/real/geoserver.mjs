/* Harmless WPS operation probes against fixed GeoServer 2.28.6.1 with its
 * 2.28.6 WPS extension. An incomplete Execute reaches its reader
 * and produces a characteristic Java exception; the requests carry no data
 * or raster input. Run with PFW_CORE set and the server port as argument. */
import { send, check, finish, until } from "./lib.mjs";

const port = Number(process.argv[2] ?? 8080);
const wps = "/geoserver/wps";
const xml = '<wps:Execute service="WPS" version="1.0.0" xmlns:wps="http://www.opengis.net/wps/1.0.0"/>';
const describe = '<wps:DescribeProcess service="WPS" version="1.0.0" xmlns:wps="http://www.opengis.net/wps/1.0.0"/>';
const wideXml = '<?xml version="1.0" encoding="UTF-16"?>' + xml;
const raw = (method, target, headers = "", body = "") =>
  `${method} ${target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n${headers}Content-Length: ${Buffer.byteLength(body, "latin1")}\r\n\r\n${body}`;
const ask = async (bytes) => (await send(port, bytes)).toString("latin1");
const kvp = (out) => out.includes("CodeType.getCodeSpace");
const xmlRead = (out) => out.includes("DataInputsType1.getInput") || out.includes("CodeType.getCodeSpace");
const pathRead = (out) => out.includes("Could not find request reader");
const q = (s) => raw("GET", `${wps}?${s}`);
const form = (s) => raw("POST", wps, "Content-Type: application/x-www-form-urlencoded\r\n", s);
const xpost = (s) => raw("POST", wps, "Content-Type: application/xml\r\n", s);
const p = (s) => raw("GET", `${wps}/${s}`);
const ucs4 = (s, le) => Buffer.from([...s].flatMap((ch) => {
  const n = ch.codePointAt(0);
  return le ? [n, 0, 0, 0] : [0, 0, 0, n];
})).toString("latin1");
const multipart = (field, value) => {
  const body = `--B\r\nContent-Disposition: form-data; name="${field}"\r\n\r\n${value}\r\n--B--\r\n`;
  return raw("POST", wps, "Content-Type: multipart/form-data; boundary=B\r\n", body);
};

if (!(await until(async () => (await ask(q("service=WPS&request=GetCapabilities"))).includes("<wps:Capabilities"), 600))) {
  console.error(`no WPS GeoServer answering on :${port}`); process.exit(2);
}
console.log("GeoServer 2.28.6.1 WPS operation spellings");
for (const [name, request, reads] of [
  ["GET Execute", q("request=Execute"), true],
  ["GET Execute through /ows", raw("GET", "/geoserver/ows?service=WPS&request=Execute"), true],
  ["GET Execute through /wms dispatcher", raw("GET", "/geoserver/wms?service=WPS&request=Execute"), true],
  ["GET uppercase", q("REQUEST=EXECUTE"), true],
  ["GET lowercase", q("request=execute"), true],
  ["GET encoded key", q("r%65quest=Execute"), true],
  ["GET encoded value", q("request=E%78ecute"), true],
  ["GET all encoded letters", q("%72%65%71%75%65%73%74=%45%78%65%63%75%74%65"), true],
  ["GET leading plus", q("request=+Execute"), true],
  ["GET leading tab", q("request=%09Execute"), true],
  ["GET 300 leading plus", q(`request=${"+".repeat(300)}Execute`), true],
  ["GET repeated same", q("request=Execute&request=Execute"), true],
  ["GET double encoded value", q("request=%2545xecute"), false],
  ["GET double encoded key", q("r%2565quest=Execute"), false],
  ["GET repeated differing", q("request=DescribeProcess&request=Execute"), false],
  ["GET slash before value", q("request=/Execute"), false],
  ["POST form", form("request=Execute"), true],
  ["POST form encoded key", form("%72equest=Execute"), true],
  ["POST form encoded value", form("request=%45xecute"), true],
  ["POST form 300 leading plus", form(`request=${"+".repeat(300)}Execute`), true],
  ["multipart request field alone", multipart("request", "Execute"), false],
]) check(name, kvp(await ask(request)) === reads);

for (const [name, request, reads] of [
  ["XML Execute", xpost(xml), true],
  ["XML text/xml", raw("POST", wps, "Content-Type: text/xml\r\n", xml), true],
  ["SOAP Execute", raw("POST", wps, "Content-Type: application/soap+xml\r\n", `<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Body>${xml}</soap:Body></soap:Envelope>`), true],
  ["XML other prefix", xpost(xml.replaceAll("wps:", "p:").replace("xmlns:wps=", "xmlns:p=")), true],
  ["XML unprefixed", xpost(xml.replaceAll("wps:", "").replace("xmlns:=", "xmlns=")), true],
  ["XML lowercase element", xpost(xml.replaceAll("Execute", "execute")), false],
  ["XML UTF-16LE BOM", xpost(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(wideXml, "utf16le")]).toString("latin1")), true],
  ["XML UTF-16BE BOM", xpost(Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(wideXml, "utf16le").swap16()]).toString("latin1")), true],
  ["XML UTF-16BE no BOM", xpost(Buffer.from(wideXml, "utf16le").swap16().toString("latin1")), true],
  ["XML UTF-16LE no BOM", xpost(Buffer.from(wideXml, "utf16le").toString("latin1")), false],
  ["XML UCS-4BE", xpost(ucs4('<?xml version="1.0" encoding="ISO-10646-UCS-4"?>' + xml, false)), true],
  ["XML UCS-4LE", xpost(ucs4('<?xml version="1.0" encoding="ISO-10646-UCS-4"?>' + xml, true)), true],
  ["XML CP037", xpost(Buffer.from("4c6fa7949340a58599a28996957e7ff14bf07f4085958396848995877e7fc3d7f0f3f77f6f6e4ca697a27ac5a78583a4a38540a28599a58983857e7fe6d7e27f40a58599a28996957e7ff14bf04bf07f40a7949395a27aa697a27e7f88a3a3977a6161a6a6a64b969785958789a24b9585a361a697a261f14bf04bf07f616e", "hex").toString("latin1")), true],
  ["XML in multipart body", multipart("body", xml), true],
  ["JSON body", raw("POST", wps, "Content-Type: application/json\r\n", '{"request":"Execute"}'), false],
  ["path Execute", p("Execute"), true],
  ["path lowercase", p("execute"), true],
  ["path encoded letter", p("Exec%75te"), false],
  ["path double slash", raw("GET", `${wps}//Execute`), false],
]) {
  const out = await ask(request);
  check(name, (name.startsWith("path") ? pathRead(out) : xmlRead(out)) === reads);
}

check("ordinary UTF-16BE DescribeProcess is served",
  (await ask(xpost(Buffer.from('<?xml version="1.0" encoding="UTF-16"?>' + describe, "utf16le").swap16().toString("latin1")))).includes("<wps:ProcessDescriptions"));
check("ordinary CP037 DescribeProcess is served",
  (await ask(xpost(Buffer.from("4c6fa7949340a58599a28996957e7ff14bf07f4085958396848995877e7fc3d7f0f3f77f6f6e4ca697a27ac485a28399898285d799968385a2a240a28599a58983857e7fe6d7e27f40a58599a28996957e7ff14bf04bf07f40a7949395a27aa697a27e7f88a3a3977a6161a6a6a64b969785958789a24b9585a361a697a261f14bf04bf07f616e", "hex").toString("latin1")))).includes("<wps:ProcessDescriptions"));

check("DescribeProcess with a padded note is served",
  (await ask(q(`request=DescribeProcess&note=${"+".repeat(50)}Execute`))).includes("<wps:ProcessDescriptions"));

if (process.env.FUZZ !== "0") {
  const { differ } = await import("./fuzz.mjs");
  const out = await differ({
    policy: "apps/geoserver-wps-execute.pfc", plain: "request=Execute",
    opts: { dport: 8080 }, n: Number(process.env.FUZZ ?? 4000),
    seed: Number(process.env.SEED ?? 20261214),
    places: [
      { name: "query", reads: async (s) => kvp(await ask(q(s))), bytes: q },
      { name: "form", reads: async (s) => kvp(await ask(form(s))), bytes: form },
    ],
  });
  check("all read KVP spellings reset", out.missed.length === 0, `${out.missed.length} missed`);
  const xmlOut = await differ({
    policy: "apps/geoserver-wps-execute.pfc", plain: "Execute",
    opts: { dport: 8080 }, n: Number(process.env.XML_FUZZ ?? 2000),
    seed: Number(process.env.SEED ?? 20261214) + 1,
    places: [
      { name: "XML local name", reads: async (s) => xmlRead(await ask(xpost(xml.replaceAll("Execute", s)))), bytes: (s) => xpost(xml.replaceAll("Execute", s)) },
      { name: "path operation", reads: async (s) => pathRead(await ask(p(s))), bytes: p },
    ],
  });
  check("all read XML and path spellings reset", xmlOut.missed.length === 0, `${xmlOut.missed.length} missed`);
}
finish();
