/* From GeoServer's source at 2.27.6 (Dispatcher, KvpUtils, StoredQuery,
 * XmlCharsetDetector): which spellings of the `service` and `ID` parameters
 * it reads, from a query, a form body, a multipart field and an XML body, and
 * which encodings it reads an XML body in. No GeoServer was run. */
export const port = 8080;

export default function ({ f, run, stream, get, post, req, part, B }) {
  const web = { dport: port };
  const strict = { ...web, knobs: { strict: 1 } };
  const form = (body, path = "/geoserver/ows") => post(path, `Content-Type: application/x-www-form-urlencoded\r\nContent-Length: ${body.length}\r\n`, body);
  const xml = (body, path = "/geoserver/wfs", type = "application/xml") => post(path, `Content-Type: ${type}\r\nContent-Length: ${body.length}\r\n`, body);
  const mp = (parts) => { const body = parts.join("") + `--${B}--\r\n`; return post("/geoserver/ows", `Content-Type: multipart/form-data; boundary=${B}\r\nContent-Length: ${body.length}\r\n`, body); };
  const byId = "urn:ogc:def:query:OGC-WFS::GetFeatureById";
  const ns = `xmlns:wfs="http://www.opengis.net/wfs/2.0" xmlns:fes="http://www.opengis.net/fes/2.0"`;

  /* ---- CVE-2026-129243: a service name with a prefix --------------------- */
  const svc = "rst(geoserver_service_prefix)";
  for (const q of ["service=x/WFS&request=CreateStoredQuery", "SERVICE=x/WFS&request=CreateStoredQuery", "Service=x/wfs&request=CreateStoredQuery",
    "request=CreateStoredQuery&service=x/WFS", "service=x%2FWFS&request=DropStoredQuery", "service=x%2fWFS&request=DropStoredQuery",
    "%73ervice=x/WFS&request=CreateStoredQuery", "%53%45%52%56%49%43%45=x/WFS&request=CreateStoredQuery", "s%65rvic%45=x/WFS",
    "service=/WFS&request=CreateStoredQuery", "service=+x/WFS", "service=topp/WFS&version=2.0.0", "service=x/WMS&request=GetMap",
    "service=WFS&service=x/WFS", "service=x?/WFS", "service=a/b/WFS", "version=2.0.0&service=x/WFS#f"])
    run(f, `GET ?${q}`, get(`/geoserver/ows?${q}`), svc, web);
  run(f, "the prefixed name as the last parameter", get("/geoserver/ows?request=CreateStoredQuery&service=x/WFS"), svc, web);
  run(f, "a prefix that looks like the end of a request line", get("/geoserver/ows?service=WFS%20HTTP/WFS"), svc, web);
  run(f, "a prefix of 300 bytes, to push the slash out of the window", get(`/geoserver/ows?service=${"a".repeat(300)}/WFS`), svc, web);
  run(f, "in a form body, first", form("service=x/WFS&request=CreateStoredQuery"), svc, web);
  run(f, "in a form body, later", form("request=CreateStoredQuery&service=x/WFS"), svc, web);
  run(f, "in a form body, with a raw space in the prefix", form("request=CreateStoredQuery&service=x y/WFS"), svc, web);
  run(f, "in a form body, the prefix padded with 300 spaces", form(`service=${" ".repeat(300)}/WFS`), svc, web);
  run(f, "on a workspace's own endpoint", get("/geoserver/topp/ows?service=x/WFS&request=CreateStoredQuery"), svc, web);
  run(f, "second request on a keep-alive connection", get("/geoserver/web/") + get("/geoserver/ows?service=x/WFS"), svc, web);
  for (const [label, attr] of [["double quotes", `service="x/WFS"`], ["single quotes", `service='x/WFS'`], ["spaces round the equals sign", `service = "x/WFS"`],
    ["a line break before the value", `service=\r\n"x/WFS"`], ["the slash as a character reference", `service="x&#47;WFS"`], ["the slash as a hex reference", `service="x&#x2F;WFS"`],
    ["an empty prefix", `service="/WFS"`], ["a prefix of 300 bytes", `service="${"a".repeat(300)}/WFS"`], ["the equals sign pushed away with 300 spaces", `service${" ".repeat(300)}="x/WFS"`],
    ["the value pushed away with 300 spaces", `service=${" ".repeat(300)}"x/WFS"`]])
    run(f, `XML body, ${label}`, xml(`<wfs:CreateStoredQuery ${attr} version="2.0.0" ${ns}/>`), svc, web);
  run(f, "XML body, the attribute on a line of its own", xml(`<wfs:DropStoredQuery\n\tservice="x/WFS"\n\tversion="2.0.0" ${ns} id="q"/>`), svc, web);
  run(f, "XML body in a SOAP envelope", xml(`<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Body><wfs:DropStoredQuery service="x/WFS" ${ns} id="q"/></soap:Body></soap:Envelope>`, "/geoserver/wfs", "application/soap+xml"), svc, web);

  /* ---- CVE-2026-120705: markup in the ID of GetFeatureById --------------- */
  const sq = `service=WFS&version=2.0.0&request=GetFeature&storedquery_id=${byId}`;
  const idr = "rst(geoserver_stored_query_id)";
  for (const id of ["x'/><fes:ResourceId rid='y", "x%27/%3E%3Cfes:ResourceId%20rid=%27y", "x%27%2f%3e%3cfes:ResourceId+rid%3d%27y", "<", "%3C", "%3c", "states.1%3C", "a?b<c", "a?b"])
    run(f, `GET &ID=${id}`, get(`/geoserver/wfs?${sq}&ID=${id}`), idr, web);
  run(f, "id in lower case", get(`/geoserver/wfs?${sq}&id=x'/><a`), idr, web);
  run(f, "the parameter name percent-encoded", get(`/geoserver/wfs?${sq}&%49%44=x'/%3Ca`), idr, web);
  run(f, "half the name percent-encoded", get(`/geoserver/wfs?${sq}&I%64=x'/%3Ca`), idr, web);
  run(f, "ID before the stored query's name", get(`/geoserver/wfs?ID=x'/%3Ca&${sq}`), idr, web);
  run(f, "ID as the first parameter of a form body", form(`ID=x'/><a&${sq}`), idr, web);
  run(f, "ID later in a form body", form(`${sq}&ID=x'/><a`), idr, web);
  run(f, "markup after 150 bytes of padding", get(`/geoserver/wfs?${sq}&ID=${"a".repeat(150)}'/%3Ca`), idr, web);
  run(f, "an ID of 300 bytes, to push the markup out of the window", get(`/geoserver/wfs?${sq}&ID=${"a".repeat(300)}'/%3Ca`), idr, web);
  run(f, "without the stored query's name at all", get(`/geoserver/wfs?ID=x%3Ca`), idr, web);

  const sqx = "rst(geoserver_stored_query_xml)";
  const call = (el, text = "states.1") => `<wfs:GetFeature service="WFS" version="2.0.0" ${ns}>${el}<wfs:Parameter name="ID">${text}</wfs:Parameter></wfs:StoredQuery></wfs:GetFeature>`;
  run(f, "XML body: a StoredQuery element", xml(call(`<wfs:StoredQuery id="${byId}">`)), sqx, web);
  run(f, "XML body: the injection as entities", xml(call(`<wfs:StoredQuery id="${byId}">`, "x&apos;/&gt;&lt;a")), sqx, web);
  run(f, "XML body: the stored query's name as character references", xml(call(`<wfs:StoredQuery id="urn:ogc:def:query:OGC-WFS::&#71;etFeatureById">`)), sqx, web);
  run(f, "XML body: another prefix", xml(call(`<w:StoredQuery id="${byId}">`).replaceAll("wfs:", "w:").replace("xmlns:wfs", "xmlns:w")), sqx, web);
  run(f, "XML body: no prefix", xml(`<GetFeature service="WFS" version="2.0.0" xmlns="http://www.opengis.net/wfs/2.0"><StoredQuery id="${byId}"><Parameter name="ID">x</Parameter></StoredQuery></GetFeature>`), sqx, web);
  run(f, "XML body: a line break after the element's name", xml(call(`<wfs:StoredQuery\n id="${byId}">`)), sqx, web);
  run(f, "XML body: on the OWS endpoint, as text/xml", xml(call(`<wfs:StoredQuery id="${byId}">`), "/geoserver/ows", "text/xml"), sqx, web);
  stream(f, "XML body: the element 5 kB into the body", [post("/geoserver/wfs", "Content-Type: application/xml\r\n", `<wfs:GetFeature service="WFS" version="2.0.0" ${ns}>`), ...Array(4).fill(`<!--${"a".repeat(1240)}-->`), `<wfs:StoredQuery id="${byId}"/></wfs:GetFeature>`], sqx, web);

  /* ---- the same parameters as multipart fields --------------------------- */
  const fld = "rst(geoserver_form_field)";
  run(f, "multipart: a field named service", mp([part(`name="service"`, "x/WFS"), part(`name="body"`, "<wfs:ListStoredQueries/>")]), fld, web);
  run(f, "multipart: a field named ID", mp([part(`name="ID"`, "x'/><a"), part(`name="body"`, "<x/>")]), fld, web);
  run(f, "multipart: the name unquoted", mp([part(`name=service`, "x/WFS")]), fld, web);
  run(f, "multipart: the name in single quotes", mp([part(`name='service'`, "x/WFS")]), fld, web);
  run(f, "multipart: the name in capitals", mp([part(`name="SERVICE"`, "x/WFS")]), fld, web);
  run(f, "multipart: spaces round the equals sign", mp([part(`name = "service"`, "x/WFS")]), fld, web);
  run(f, "multipart: the parameter's own name in capitals", mp([part(`NAME="service"`, "x/WFS")]), fld, web);
  run(f, "multipart: a filename after the name", mp([part(`name="id"; filename="a.txt"`, "x'/><a")]), fld, web);

  /* ---- XML in an encoding the rules cannot read -------------------------- */
  const wide = "rst(geoserver_xml_encoding)";
  const utf16 = (s, be) => [...s].map((c) => (be ? "\0" + c : c + "\0")).join("");
  const body = `<?xml version="1.0" encoding="UTF-16"?><wfs:DropStoredQuery service="x/WFS" id="q" ${ns}/>`;
  run(f, "XML body in UTF-16LE", xml(utf16(body)), wide, web);
  run(f, "XML body in UTF-16BE", xml(utf16(body, true)), wide, web);
  run(f, "XML body in UTF-16LE with a byte order mark", xml("\xff\xfe" + utf16(body)), wide, web);
  run(f, "XML body in UTF-16BE with a byte order mark", xml("\xfe\xff" + utf16(body, true)), wide, web);
  run(f, "XML body in UCS-4", xml([...body].map((c) => "\0\0\0" + c).join("")), wide, web);
  run(f, "XML body in EBCDIC", xml("\x4c\x6f\xa7\x94\x93\x40"), wide, web);

  /* ---- what GeoServer's clients send ------------------------------------- */
  for (const q of ["service=WFS&version=2.0.0&request=GetCapabilities", "SERVICE=WMS&VERSION=1.3.0&REQUEST=GetCapabilities", "request=GetCapabilities&service=WFS",
    "service=WMS&version=1.1.1&request=GetMap&layers=topp:states&styles=&bbox=-124.7,24.9,-66.9,49.3&width=768&height=330&srs=EPSG:4326&format=image/png",
    "service=WMS&version=1.1.1&request=GetMap&layers=topp:states&format=application/openlayers",
    "service=WFS&version=1.0.0&request=GetFeature&typeName=topp:states&maxFeatures=50&outputFormat=application/json",
    "service=WFS&version=2.0.0&request=GetFeature&typeNames=topp:states&featureID=states.1",
    "service=WFS&version=1.1.0&request=GetFeature&typeName=topp:states&cql_filter=PERSONS%3C1000000",
    "service=WFS&version=1.1.0&request=GetFeature&typeName=topp:states&filter=%3CFilter%3E%3CPropertyIsLessThan%3E%3CPropertyName%3EPERSONS%3C/PropertyName%3E%3CLiteral%3E5%3C/Literal%3E%3C/PropertyIsLessThan%3E%3C/Filter%3E",
    `${sq}&ID=states.1`, `${sq}&id=states.1`, `${sq}&ID=topp:states.23`, `service=WFS&version=2.0.0&request=ListStoredQueries`,
    `service=WFS&version=2.0.0&request=DescribeStoredQueries&storedQuery_Id=${byId}`,
    "service=CSW&version=2.0.2&request=GetRecordById&id=urn:uuid:19887a8a-f6b0-4a63-ae56-7fba0e17801f&elementSetName=full",
    "service=WCS&version=2.0.1&request=DescribeCoverage&coverageId=nurc__Arc_Sample", "service=WPS&version=1.0.0&request=DescribeProcess&identifier=JTS:buffer",
    "service=WMTS&request=GetTile&layer=topp:states&tilematrixset=EPSG:4326&tilematrix=EPSG:4326:3&tilerow=2&tilecol=4&format=image/png",
    "service=WMS&request=GetFeatureInfo&query_layers=topp:states&info_format=text/html&x=50&y=50&width=101&height=101"])
    run(f, `GET ?${q.slice(0, 70)}`, get(`/geoserver/ows?${q}`), "pass", web);
  run(f, "service as the last parameter, before HTTP/1.1", get("/geoserver/ows?request=GetCapabilities&service=WFS"), "pass", web);
  run(f, "service as the last parameter, HTTP/1.0", "GET /geoserver/ows?service=WMS HTTP/1.0\r\n\r\n", "pass", web);
  run(f, "the service from the path", get("/geoserver/topp/wfs?request=GetFeature&typeNames=topp:states&count=10"), "pass", web);
  run(f, "a WFS query as a form", form("service=WFS&version=2.0.0&request=GetFeature&typeNames=topp:states&count=5"), "pass", web);
  run(f, "a WFS query in XML", xml(`<wfs:GetFeature service="WFS" version="2.0.0" ${ns}><wfs:Query typeNames="topp:states"><fes:Filter><fes:ResourceId rid="states.1"/></fes:Filter></wfs:Query></wfs:GetFeature>`), "pass", web);
  run(f, "a WFS 1.1 query in XML, single quotes", xml(`<wfs:GetFeature service='WFS' version='1.1.0' xmlns:wfs='http://www.opengis.net/wfs'><wfs:Query typeName='topp:states'/></wfs:GetFeature>`), "pass", web);
  run(f, "ListStoredQueries in XML", xml(`<wfs:ListStoredQueries service="WFS" version="2.0.0" ${ns}/>`), "pass", web);
  run(f, "DescribeStoredQueries in XML", xml(`<wfs:DescribeStoredQueries service="WFS" version="2.0.0" ${ns}><wfs:StoredQueryId>${byId}</wfs:StoredQueryId></wfs:DescribeStoredQueries>`), "pass", web);
  run(f, "a WFS transaction", xml(`<wfs:Transaction service="WFS" version="1.1.0" xmlns:wfs="http://www.opengis.net/wfs" xmlns:topp="http://www.openplans.org/topp"><wfs:Insert><topp:tasmania_roads><topp:TYPE>alley</topp:TYPE></topp:tasmania_roads></wfs:Insert></wfs:Transaction>`), "pass", web);
  run(f, "a WPS Execute", xml(`<wps:Execute version="1.0.0" service="WPS" xmlns:wps="http://www.opengis.net/wps/1.0.0" xmlns:ows="http://www.opengis.net/ows/1.1"><ows:Identifier>JTS:buffer</ows:Identifier></wps:Execute>`, "/geoserver/wps"), "pass", web);
  run(f, "a WMS GetMap with an SLD body", xml(`<ogc:GetMap xmlns:ogc="http://www.opengis.net/ows" version="1.1.1" service="WMS"><StyledLayerDescriptor version="1.0.0"><NamedLayer><Name>topp:states</Name></NamedLayer></StyledLayerDescriptor></ogc:GetMap>`, "/geoserver/wms"), "pass", web);
  run(f, "the admin console", get("/geoserver/web/"), "pass", web);
  run(f, "the admin console's sign-in", form("username=admin&password=correct+horse", "/geoserver/j_spring_security_check"), "pass", web);
  run(f, "a page of the admin console", get("/geoserver/web/wicket/bookmarkable/org.geoserver.web.data.layer.LayerPage?12&filter=false"), "pass", web);
  run(f, "the REST API", get("/geoserver/rest/workspaces/topp/datastores.json", "Authorization: Basic YWRtaW46Z2Vvc2VydmVy\r\n"), "pass", web);
  run(f, "a shapefile uploaded over REST", req("PUT", "/geoserver/rest/workspaces/topp/datastores/roads/file.shp", "Content-Type: application/zip\r\n", "PK\x03\x04\x14\x00\x00\x00\x08\x00" + "\x00\x01\x02<\x00".repeat(20)), "pass", web);
  run(f, "a style uploaded over REST", req("POST", "/geoserver/rest/styles", "Content-Type: application/vnd.ogc.sld+xml\r\n", `<?xml version="1.0" encoding="UTF-8"?><StyledLayerDescriptor version="1.0.0"><NamedLayer><Name>roads</Name></NamedLayer></StyledLayerDescriptor>`), "pass", web);
  run(f, "a multipart upload with other field names", mp([part(`name="body"`, "<wfs:ListStoredQueries/>"), part(`name="file"; filename="roads.zip"`, "PK\x03\x04", "application/zip"), part(`name="identifier"`, "1"), part(`name="services"`, "wfs")]), "pass", web);
  run(f, "a tile from the cache", get("/geoserver/gwc/service/wmts/rest/topp:states/EPSG:4326/EPSG:4326:3/2/4?format=image/png"), "pass", web);
  run(f, "the stored query's name in a Referer", get("/geoserver/web/", `Referer: http://example.test/geoserver/wfs?${sq}&ID=states.1\r\n`), "pass", web);

  /* ---- encodings the parameters can hide in: reset only when asked ------- */
  const chunked = post("/geoserver/ows", "Content-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n", "4\r\nserv\r\nd\r\nice=x/WFS&a=b\r\n0\r\n\r\n");
  const gz = post("/geoserver/wfs", "Content-Type: application/xml\r\nContent-Encoding: gzip\r\n", "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03");
  run(f, "a chunked body", chunked, "pass", web);
  run(f, "a gzip body", gz, "pass", web);
  run(f, "strict=1: a chunked body", chunked, "rst(geoserver_encoding)", strict);
  run(f, "strict=1: a gzip body", gz, "rst(geoserver_encoding)", strict);
  const word = mp([part(`name="=?UTF-8?B?c2VydmljZQ==?="`, "x/WFS"), part(`name="body"`, "<x/>")]);
  run(f, "a multipart field's name as an encoded word", word, "pass", web);
  run(f, "strict=1: a multipart field's name as an encoded word", word, "rst(geoserver_encoding)", strict);
  run(f, "strict=1: Transfer-Encoding spelled another way", req("POST", "/geoserver/ows", "TRANSFER-ENCODING :chunked\r\n", "0\r\n\r\n"), "rst(geoserver_encoding)", strict);
  run(f, "strict=1: a capabilities request, Accept-Encoding is not one of them", get("/geoserver/ows?service=WFS&request=GetCapabilities", "Accept-Encoding: gzip, deflate\r\n"), "pass", strict);
  run(f, "strict=1: a WFS query in XML", xml(`<wfs:GetFeature service="WFS" version="2.0.0" ${ns}><wfs:Query typeNames="topp:states"/></wfs:GetFeature>`), "pass", strict);

  run(f, "another port", get("/geoserver/ows?service=x/WFS"), "pass", { dport: 80 });
  run(f, "port knob", get("/geoserver/ows?service=x/WFS"), svc, { dport: 80, knobs: { port: 80 } });
}

/* Sent through a firewall enforcing this policy with `pfw apply -f` (test/e2e.mjs). */
export const e2e = ({ url }) => [
  { name: "a service name with a prefix", curl: [`${url}/geoserver/ows?service=x/WFS&request=CreateStoredQuery`], want: "cut" },
  { name: "markup in the ID of GetFeatureById", curl: [`${url}/geoserver/wfs?service=WFS&version=2.0.0&request=GetFeature&storedquery_id=urn:ogc:def:query:OGC-WFS::GetFeatureById&ID=x%27/%3E%3Ca`], want: "cut" },
  { name: "a StoredQuery element in an XML body", curl: ["-H", "Content-Type: application/xml", "-d", `<wfs:GetFeature service="WFS" version="2.0.0" xmlns:wfs="http://www.opengis.net/wfs/2.0"><wfs:StoredQuery id="urn:ogc:def:query:OGC-WFS::GetFeatureById"/></wfs:GetFeature>`, `${url}/geoserver/wfs`], want: "cut" },
  { name: "a capabilities request", curl: [`${url}/geoserver/ows?service=WFS&version=2.0.0&request=GetCapabilities`], want: "served" },
  { name: "GetFeatureById with a feature's id", curl: [`${url}/geoserver/wfs?service=WFS&version=2.0.0&request=GetFeature&storedquery_id=urn:ogc:def:query:OGC-WFS::GetFeatureById&ID=states.1`], want: "served" },
  { name: "strict=1: a chunked request", knobs: { strict: 1 }, curl: ["-H", "Transfer-Encoding: chunked", "-d", "service=WFS&request=GetCapabilities", `${url}/geoserver/ows`], want: "cut" },
];

/* In the kernel: test/kernel.mjs loads the policy into the real program and
 * sends these over loopback TCP, each chunk a segment of its own. */
export async function kernel({ withPolicy, carried, blocked, get, segs, pad }) {
  await withPolicy({}, async () => {
    const byId = "storedquery_id=urn:ogc:def:query:OGC-WFS::GetFeatureById";
    await carried("twenty keep-alive OWS requests", Array.from({ length: 20 }, (_, i) => get(`/geoserver/ows?service=WMS&version=1.1.1&request=GetMap&layers=topp:states&bbox=-124.7,24.9,-66.9,49.3&width=${700 + i}&height=330&srs=EPSG:4326&format=image/png`)));
    await carried("GetFeatureById with a feature's id", [get(`/geoserver/wfs?service=WFS&version=2.0.0&request=GetFeature&${byId}&ID=states.1`)]);
    await carried("a chunked form, which only strict resets", [`POST /geoserver/ows HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n`, `b\r\nservice=WFS\r\n0\r\n\r\n`]);
    await blocked("service=x/WFS", [get("/geoserver/ows?service=x/WFS&request=CreateStoredQuery")]);
    await blocked("the parameter split mid-word across segments", [`GET /geoserver/ows?request=CreateStoredQuery&serv`, `ice=x`, `/WFS HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("6 kB of prefix before the slash", [`GET /geoserver/ows?service=`, ...segs(pad(6000)), `/WFS HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("the ID's markup in the next segment", [`GET /geoserver/wfs?${byId}&ID=states.1'/`, `%3Ca HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("markup 6 kB into an ID", [`POST /geoserver/wfs HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n${byId}&ID=`, ...segs(pad(6000)), `'/><a`]);
    await blocked("a StoredQuery element 6 kB into an XML body, split mid-name", [`POST /geoserver/wfs HTTP/1.1\r\nHost: t\r\nContent-Type: application/xml\r\n\r\n<wfs:GetFeature service="WFS" version="2.0.0"><!--`, ...segs(pad(6000)), `--><wfs:Stored`, `Query id="q"/></wfs:GetFeature>`]);
    await blocked("after 12 kB of ordinary requests on the connection", [...Array.from({ length: 30 }, (_, i) => get(`/geoserver/ows?service=WFS&request=GetCapabilities&n=${i}`, `X-Pad: ${pad(350)}\r\n`)), get("/geoserver/ows?service=x/WFS")]);
  });
  await withPolicy({ strict: 1 }, async () => {
    await blocked("strict=1 resets a chunked form", [`POST /geoserver/ows HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n`]);
    await carried("strict=1 carries a capabilities request", [get("/geoserver/ows?service=WFS&request=GetCapabilities", "Accept-Encoding: gzip\r\n")]);
  });
}
