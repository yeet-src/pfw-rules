/* GeoServer 2.28.6.1 with the official WPS extension answered the spelling
 * probes in test/real/geoserver.mjs. Source: 2.28.5 and fix 4cac11f1. */
export const port = 8080;

export default function ({ f, run, stream, get, post, req, part, B }) {
  const web = { dport: port };
  const kvp = "rst(wps_execute_kvp)";
  const xml = "rst(wps_execute_xml)";
  const path = "rst(wps_execute_path)";
  const wide = xml;
  const wps = "/geoserver/wps";
  const ows = "/geoserver/ows";
  const call = (name = "wps:Execute") => {
    const uri = "http://www.opengis.net/wps/1.0.0";
    const extra = name === "Execute" ? ` xmlns="${uri}"` : name.startsWith("wps:") ? "" : ` xmlns:${name.split(":")[0]}="${uri}"`;
    return `<${name} service="WPS" version="1.0.0" xmlns:wps="${uri}"${extra}><wps:Identifier>JTS:buffer</wps:Identifier></${name}>`;
  };
  const form = (body, target = ows) => post(target, "Content-Type: application/x-www-form-urlencoded\r\n", body);
  const xpost = (body, target = wps, type = "application/xml") => post(target, `Content-Type: ${type}\r\n`, body);
  const mp = (parts, target = ows) => { const body = parts.join("") + `--${B}--\r\n`; return post(target, `Content-Type: multipart/form-data; boundary=${B}\r\n`, body); };

  // Dispatcher gets KVP from the query or an application/x-www-form-urlencoded body.
  for (const [label, target] of [
    ["GET /wps KVP", `${wps}?service=WPS&request=Execute&identifier=JTS:buffer`],
    ["GET /ows KVP", `${ows}?service=WPS&request=Execute`],
    ["GET through WMS dispatcher", "/geoserver/wms?service=WPS&request=Execute"],
    ["workspace WPS KVP", `/geoserver/topp/wps?service=WPS&request=Execute`],
    ["uppercase key and value", `${wps}?SERVICE=WPS&REQUEST=EXECUTE`],
    ["lowercase key and value", `${wps}?service=wps&request=execute`],
    ["operation before service", `${ows}?request=Execute&service=WPS`],
    ["repeated identical request key", `${wps}?request=Execute&request=Execute`],
    ["leading plus", `${wps}?request=+Execute&service=WPS`],
    ["leading percent space", `${wps}?request=%20Execute&service=WPS`],
    ["leading percent tab", `${wps}?request=%09Execute&service=WPS`],
    ["leading percent control", `${wps}?request=%1fExecute&service=WPS`],
    ["one encoded value letter", `${wps}?request=E%78ecute&service=WPS`],
    ["every value letter encoded", `${wps}?request=%45%78%65%63%75%74%65&service=WPS`],
    ["one encoded key letter", `${wps}?r%65quest=Execute&service=WPS`],
    ["every key letter encoded", `${wps}?%72%65%71%75%65%73%74=Execute&service=WPS`],
    ["query parameter after 300 bytes", `${wps}?pad=${"a".repeat(300)}&request=Execute`],
    ["32 spaces before value", `${wps}?request=${"+".repeat(32)}Execute`],
    ["32 percent spaces before value", `${wps}?request=${"%20".repeat(32)}Execute`],
  ]) run(f, label, get(target), kvp, web);
  run(f, "POST form on /ows", form("service=WPS&request=Execute&identifier=JTS%3Abuffer"), kvp, web);
  run(f, "POST form with encoded key", form("service=WPS&%72equest=%45xecute"), kvp, web);
  run(f, "POST form with request last", form("service=WPS&version=1.0.0&request=Execute"), kvp, web);
  run(f, "POST form on /wps", form("request=Execute&service=WPS", wps), kvp, web);
  run(f, "POST form with 300 leading plus", form(`request=${"+".repeat(300)}Execute`, wps), kvp, web);
  run(f, "POST form with leading raw controls", form("request=\t\0Execute&service=WPS"), kvp, web);
  run(f, "HEAD request with KVP operation", req("HEAD", `${wps}?request=Execute`), "pass", web);
  run(f, "absolute-form request target", get(`http://geo.example.test:8080${wps}?request=Execute`), kvp, web);
  run(f, "tab after the method, conservatively reset", `GET\t${wps}?request=Execute HTTP/1.1\r\nHost: x\r\n\r\n`, kvp, web);
  run(f, "same operation on keep-alive after capabilities", get(`${wps}?service=WPS&request=GetCapabilities`) + get(`${wps}?request=Execute`), kvp, web);

  // Dispatcher.readOpPost takes the root element's local name; WPS accepts
  // a namespace prefix of any length, SOAP, and XML in a multipart body.
  for (const [label, body, target] of [
    ["XML WPS Execute", call(), wps],
    ["XML on generic OWS", call(), ows],
    ["XML on workspace endpoint", call(), "/geoserver/topp/wps"],
    ["unprefixed Execute", call("Execute"), wps],
    ["another namespace prefix", call("p:Execute"), wps],
    ["long namespace prefix", call(`${"p".repeat(300)}:Execute`), wps],
    ["XML declaration", `<?xml version="1.0"?>${call()}`, wps],
    ["XML comment before root", `<!--${"a".repeat(300)}-->${call()}`, wps],
  ]) run(f, label, xpost(body, target), xml, web);
  run(f, "SOAP body", xpost(`<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Body>${call()}</soap:Body></soap:Envelope>`, wps, "application/soap+xml"), xml, web);
  run(f, "text/xml WPS Execute", xpost(call(), wps, "text/xml"), xml, web);
  run(f, "multipart XML body field", mp([part('name="body"', call())]), xml, web);
  stream(f, "XML body after 6 kB of comments", [xpost("<!--"), ...Array(5).fill("a".repeat(1200)), `-->${call()}`], xml, web);
  for (const [label, disp] of [
    ["multipart request field, quoted", 'name="request"'],
    ["multipart request field, bare", "name=request"],
    ["multipart request field, single quoted", "name='request'"],
    ["multipart request field, uppercase", 'NAME="REQUEST"'],
    ["multipart request field, spaces around equals", 'name = "request"'],
  ]) run(f, label, mp([part(disp, "Execute")]), "pass", web);
  stream(f, "multipart field value after 6 kB of padding", [post(ows, `Content-Type: multipart/form-data; boundary=${B}\r\n`, `--${B}\r\nContent-Disposition: form-data; name="request"\r\n\r\n`), ...Array(5).fill(" ".repeat(1200)), `Execute\r\n--${B}--\r\n`], "pass", web);

  // WPS is also mapped at /wps/*; Dispatcher falls back to that context.
  for (const [label, target] of [
    ["path operation", `${wps}/Execute`],
    ["path operation and query", `${wps}/Execute?service=WPS`],
    ["encoded path letter", `${wps}/Exec%75te`],
    ["encoded operation", `${wps}/%45%78%65%63%75%74%65`],
    ["workspace path operation", "/geoserver/topp/wps/Execute"],
    ["path parameter", `${wps};jsessionid=abc/Execute`],
    ["lowercase path, conservatively reset", `${wps}/execute`],
    ["double slash before operation", `${wps}//Execute`],
    ["dot segment before operation", `${wps}/./Execute`],
    ["parent segment before operation", `${wps}/x/../Execute`],
  ]) run(f, label, get(target), ["encoded path letter", "encoded operation", "path parameter", "double slash before operation", "dot segment before operation", "parent segment before operation"].includes(label) ? "pass" : path, web);
  run(f, "POST path operation", post(`${wps}/Execute`, "Content-Type: application/x-www-form-urlencoded\r\n", "service=WPS"), path, web);

  // RequestUtils detects XML encodings from the first bytes, as the other
  // GeoServer policy records; these cannot be inspected as ASCII tokens.
  const utf16 = (s, be) => [...s].map((c) => be ? `\0${c}` : `${c}\0`).join("");
  run(f, "UTF-16LE XML", xpost(utf16(call())), wide, web);
  run(f, "UTF-16BE XML", xpost(utf16(call(), true)), wide, web);
  run(f, "UTF-16LE with BOM", xpost(`\xff\xfe${utf16(call())}`), wide, web);
  run(f, "UTF-16BE with BOM", xpost(`\xfe\xff${utf16(call(), true)}`), wide, web);
  run(f, "UCS-4 XML", xpost([...call()].map((c) => `\0\0\0${c}`).join("")), wide, web);
  run(f, "UCS-4LE XML", xpost([...call()].map((c) => `${c}\0\0\0`).join("")), wide, web);
  const cp037Execute = Buffer.from("4c6fa7949340a58599a28996957e7ff14bf07f4085958396848995877e7fc3d7f0f3f77f6f6e4ca697a27ac5a78583a4a38540a28599a58983857e7fe6d7e27f40a58599a28996957e7ff14bf04bf07f40a7949395a27aa697a27e7f88a3a3977a6161a6a6a64b969785958789a24b9585a361a697a261f14bf04bf07f616e", "hex").toString("latin1");
  run(f, "CP037 XML Execute", xpost(cp037Execute), wide, web);

  // Product traffic that must continue on the same port.
  for (const [label, target] of [
    ["admin UI", "/geoserver/web/"],
    ["admin layer page", "/geoserver/web/wicket/bookmarkable/org.geoserver.web.data.layer.LayerPage"],
    ["WPS capabilities", `${wps}?service=WPS&request=GetCapabilities`],
    ["WPS process description", `${wps}?service=WPS&request=DescribeProcess&identifier=JTS:buffer`],
    ["WPS execution status", `${wps}?service=WPS&request=GetExecutionStatus&id=123`],
    ["WPS execution result", `${wps}?service=WPS&request=GetExecutionResult&id=123`],
    ["WMS map", "/geoserver/wms?service=WMS&request=GetMap&layers=topp:states"],
    ["WFS features", "/geoserver/wfs?service=WFS&request=GetFeature&typeNames=topp:states"],
    ["WCS coverage description", "/geoserver/wcs?service=WCS&request=DescribeCoverage"],
    ["REST workspace API", "/geoserver/rest/workspaces/topp.json"],
    ["tile cache", "/geoserver/gwc/service/wmts/rest/topp:states"],
    ["neighbouring path operation", `${wps}/DescribeProcess`],
    ["neighbouring operation value", `${wps}?request=DescribeProcess`],
  ]) run(f, label, get(target), "pass", web);
  run(f, "WPS XML DescribeProcess", xpost('<wps:DescribeProcess service="WPS" version="1.0.0" xmlns:wps="http://www.opengis.net/wps/1.0.0"/>'), "pass", web);
  run(f, "lowercase XML element, a different local name", xpost('<wps:execute service="WPS" xmlns:wps="http://www.opengis.net/wps/1.0.0"/>'), "pass", web);
  run(f, "WFS XML GetFeature", xpost('<wfs:GetFeature service="WFS" version="2.0.0" xmlns:wfs="http://www.opengis.net/wfs/2.0"/>', ows), "pass", web);
  run(f, "ordinary WPS form", form("service=WPS&request=DescribeProcess&identifier=JTS%3Abuffer"), "pass", web);
  run(f, "REST style upload", req("POST", "/geoserver/rest/styles", "Content-Type: application/vnd.ogc.sld+xml\r\n", "<StyledLayerDescriptor><NamedLayer><Name>roads</Name></NamedLayer></StyledLayerDescriptor>"), "pass", web);
  run(f, "REST data upload", req("PUT", "/geoserver/rest/workspaces/topp/datastores/roads/file.shp", "Content-Type: application/zip\r\n", "PK\x03\x04" + "x".repeat(2000)), "pass", web);
  run(f, "REST JSON that quotes a WPS request", post("/geoserver/rest/workspaces", "Content-Type: application/json\r\n", '{"note":"request=Execute"}'), "pass", web);
  run(f, "WPS JSON body has no operation", xpost('{"request":"Execute"}', wps, "application/json"), "pass", web);
  run(f, "multipart with an ordinary WPS body", mp([part('name="body"', '<wps:DescribeProcess service="WPS"/>')]), "pass", web);
  run(f, "multipart request field with an ordinary value", mp([part('name="request"', "DescribeProcess")]), "pass", web);
  run(f, "padded ordinary query value", get(`${wps}?request=${"+".repeat(300)}DescribeProcess`), "pass", web);
  run(f, "padded ordinary form value", form(`request=${"+".repeat(300)}DescribeProcess`, wps), "pass", web);
  run(f, "documented cost: DescribeProcess with a padded note", get(`${wps}?request=DescribeProcess&note=${"+".repeat(50)}Execute`), kvp, web);
  run(f, "double encoded value is a different operation", get(`${wps}?request=%2545xecute`), "pass", web);
  run(f, "double encoded key is not request", get(`${wps}?r%2565quest=Execute`), "pass", web);
  run(f, "longer query operation is conservatively reset", get(`${wps}?request=ExecuteLater`), kvp, web);
  run(f, "longer form operation is conservatively reset", form("request=ExecuteLater", wps), kvp, web);
  run(f, "XML operation with a longer name", xpost(call().replaceAll("Execute", "ExecuteLater")), "pass", web);
  run(f, "path operation with a longer name", get(`${wps}/ExecuteLater`), "pass", web);
  run(f, "UTF-16BE DescribeProcess served by GeoServer", xpost(utf16('<?xml version="1.0" encoding="UTF-16"?><wps:DescribeProcess service="WPS" version="1.0.0" xmlns:wps="http://www.opengis.net/wps/1.0.0"/>', true)), "pass", web);
  run(f, "CP037 DescribeProcess served by GeoServer", xpost(Buffer.from("4c6fa7949340a58599a28996957e7ff14bf07f4085958396848995877e7fc3d7f0f3f77f6f6e4ca697a27ac485a28399898285d799968385a2a240a28599a58983857e7fe6d7e27f40a58599a28996957e7ff14bf04bf07f40a7949395a27aa697a27e7f88a3a3977a6161a6a6a64b969785958789a24b9585a361a697a261f14bf04bf07f616e", "hex").toString("latin1")), "pass", web);
  run(f, "OPTIONS on the same path", req("OPTIONS", `${wps}/Execute`), "pass", web);
  run(f, "PUT with the same request parameter", req("PUT", `${wps}?request=Execute`), "pass", web);
  run(f, "DELETE with an Execute XML body", req("DELETE", wps, "Content-Type: application/xml\r\n", call()), "pass", web);
  run(f, "admin login", form("username=admin&password=correct+horse", "/geoserver/j_spring_security_check"), "pass", web);
  run(f, "another port", get(`${wps}?request=Execute`), "pass", { dport: 80 });
  run(f, "port knob", get(`${wps}?request=Execute`), kvp, { dport: 80, knobs: { port: 80 } });
  stream(f, "KVP name split in interpreter (kernel reassembles)", [get(`${wps}?request=DescribeProcess`), get(`${wps}?request=Execute`)], kvp, web);
}

export const e2e = ({ url }) => [
  { name: "WPS Execute KVP", curl: [`${url}/geoserver/wps?service=WPS&request=Execute&identifier=JTS:buffer`], want: "cut" },
  { name: "WPS Execute XML", curl: ["-H", "Content-Type: application/xml", "-d", '<wps:Execute service="WPS" version="1.0.0" xmlns:wps="http://www.opengis.net/wps/1.0.0"/>', `${url}/geoserver/wps`], want: "cut" },
  { name: "WPS DescribeProcess", curl: [`${url}/geoserver/wps?service=WPS&request=DescribeProcess&identifier=JTS:buffer`], want: "served" },
  { name: "WMS GetMap", curl: [`${url}/geoserver/wms?service=WMS&request=GetMap&layers=topp:states`], want: "served" },
];

export async function kernel({ withPolicy, carried, blocked, get, segs, pad }) {
  await withPolicy({}, async () => {
    await carried("WPS capabilities and WMS map", [get("/geoserver/wps?service=WPS&request=GetCapabilities"), get("/geoserver/wms?service=WMS&request=GetMap")]);
    await blocked("WPS Execute KVP", [get("/geoserver/wps?service=WPS&request=Execute")]);
    await blocked("KVP name split across TCP segments", ["GET /geoserver/wps?service=WPS&re", "quest=Execute HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("XML local name split across TCP segments", ["POST /geoserver/wps HTTP/1.1\r\nHost: t\r\nContent-Type: application/xml\r\n\r\n<wps:Exe", "cute service=\"WPS\"/>"]);
    await blocked("operation 6 kB into a query value", ["GET /geoserver/wps?pad=", ...segs(pad(6000)), "&request=Execute HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await blocked("XML operation 6 kB into comments", ["POST /geoserver/wps HTTP/1.1\r\nHost: t\r\nContent-Type: application/xml\r\n\r\n<!--", ...segs(pad(6000)), "--><wps:Execute service=\"WPS\"/>"]);
    await blocked("padded request value", [`GET /geoserver/wps?request=${"+".repeat(300)}Execute HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("padded value split after its parameter name", ["GET /geoserver/wps?request=", "+".repeat(400), "Execute HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await carried("padded ordinary request value", [`GET /geoserver/wps?request=${"+".repeat(300)}DescribeProcess HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await carried("padded ordinary value split after its parameter name", ["GET /geoserver/wps?request=", "+".repeat(400), "DescribeProcess HTTP/1.1\r\nHost: t\r\n\r\n"]);
    await carried("multipart request field split across TCP segments", [`POST /geoserver/ows HTTP/1.1\r\nHost: t\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n--B\r\nContent-Disposition: form-data; name=requ`, `est\r\n\r\nExecute\r\n--B--\r\n`]);
    await carried("multipart request field with 6 kB before value", [`POST /geoserver/ows HTTP/1.1\r\nHost: t\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n--B\r\nContent-Disposition: form-data; name=request\r\n\r\n`, ...segs(" ".repeat(6000)), `Execute\r\n--B--\r\n`]);
  });
}
