/* A harmless Oracle Net CONNECT captured from python-oracledb 3.4.2 to the
 * fixed Oracle 23.26.4 listener. test/real/oracle.mjs asks that listener which
 * descriptor spellings reach XML DB: a GET / then returns HTTP 401. These
 * cases carry no Authorization header and no attack. sqlConnect is the
 * first packet of a python-oracledb session that completed SELECT 1 FROM DUAL. */
export const port = 1521;
const HEADER = Buffer.from("004a000001000000013f012c0401200020004f980000000100f8004a00000000848400000000000000000000000000000000000000000000000000002000000020000000000000000001", "hex");
const BASE = "(DESCRIPTION=(TRANSPORT_CONNECT_TIMEOUT=4)(ADDRESS=(PROTOCOL=tcp)(HOST=127.0.0.1)(PORT=49599))(CONNECT_DATA=(SERVICE_NAME=FREEXDB)(CID=(PROGRAM=/usr/local/bin/python3)(HOST=actor)(USER=))(PRESENTATION=HTTP)(CONNECTION_ID=UcI/1sdBUCkOTRNdaJemTg==)))";
const field = "(PRESENTATION=HTTP)";
const SQL_DESC = "(DESCRIPTION=(ADDRESS=(PROTOCOL=tcp)(HOST=127.0.0.1)(PORT=15521))(CONNECT_DATA=(SERVICE_NAME=FREE)(CID=(PROGRAM=/usr/local/bin/python3)(HOST=actor)(USER=))(CONNECTION_ID=FH5CT0PNe64llrtDTks3Ew==)))";
const sqlHeader = Buffer.from(HEADER);
sqlHeader.writeUInt16BE(sqlHeader.length + Buffer.byteLength(SQL_DESC), 0);
sqlHeader.writeUInt16BE(Buffer.byteLength(SQL_DESC), 24);
export const sqlConnect = Buffer.concat([sqlHeader, Buffer.from(SQL_DESC, "ascii")]);

export function connect(presentation = field, { service = "FREEXDB", before = "" } = {}) {
  const desc = Buffer.from(BASE.replace("SERVICE_NAME=FREEXDB", `SERVICE_NAME=${service}`).replace(field, before + presentation), "latin1");
  if (desc.length > 65525) throw new Error("descriptor too long for this captured TNS frame");
  const header = Buffer.from(HEADER);
  header.writeUInt16BE(desc.length, 24);
  const data = Buffer.alloc(10);
  data.writeUInt16BE(desc.length + 10, 0);
  data[4] = 6; // TNS DATA carrying the CONNECT descriptor
  return Buffer.concat([header, data, desc]);
}
export function data(text) {
  const body = Buffer.from(text, "latin1"), h = Buffer.alloc(10);
  // After ACCEPT this listener uses the extended four-byte TNS length.
  h.writeUInt32BE(body.length + 10, 0);
  h[4] = 6;
  return Buffer.concat([h, body]);
}
export const harmlessGet = data("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n");

export default function ({ f, run, stream }) {
  const net = { dport: port };
  const hit = "rst(oracle_xdb_http)";
  // Every one reached XML DB and answered HTTP 401 in test/real/oracle.mjs.
  for (const s of [
    field, "(presentation=http)", "(Presentation=Http)", "(PRESENTATION =HTTP)",
    "(PRESENTATION= HTTP)", "( PRESENTATION=HTTP)", "(PRESENTATION\t=HTTP)",
    "(PRESENTATION=\tHTTP)", "(PRESENTATION\r=HTTP)", "(PRESENTATION=\rHTTP)",
    "(PRESENTATION\n=HTTP)", "(PRESENTATION=\nHTTP)", "(PRESENTATION=HTTP )",
    "(PRESENTATION=HTTP\t)", "(PRESENTATION=HTTP\r)", "(PRESENTATION=HTTP\n)",
    "(PRESENTATION=\t\r\n HTTP)", "(PRESENTATION=\"HTTP\")",
    "(PRESENTATION=\" HTTP \" )", "(PRESENTATION= http )",
    "(\"PRESENTATION\"=HTTP)", "(\"PRESENTATION\"=\"HTTP\")",
    "( \"PRESENTATION\" = \"HTTP\" )", "(\" PRESENTATION \"=HTTP)",
    "(\"PRESENTATION \"=HTTP)", "(\"PRESENTATION\"=\" HTTP \" )",
    "(PRESENTATION=HTTP)(PRESENTATION=SQL)",
    "(SESSION=RAW)(PRESENTATION=HTTP)", "(PRESENTATION=HTTP)(SESSION=RAW)",
  ]) run(f, `XML DB presentation ${JSON.stringify(s)}`, connect(s), hit, net);

  // The fixed listener did not route these through XML DB.
  for (const s of [
    "(PRESENTATION=HTXP)", "(PRESENTATION=HT%54P)",
    "(PRESENTATION=H TTP)", "(PRESENTATION=H\tTTP)",
    "(PRESENTATION=\vHTTP)", "(PRESENTATION=\fHTTP)",
    "(PRESENTATION='HTTP')", "(PRESENTATION=HTTP/1.1)",
    "(PRESENTATION=HTTP;X)", "(PRESENTATION=HTTP ABC)",
    "(PRESENTATION=HTTP\0)", "(PRESENTATION=HTTP\x01)",
    "(PRESENTATION=SQL)(PRESENTATION=HTTP)",
  ]) run(f, `refused presentation ${JSON.stringify(s)}`, connect(s), s.includes("(PRESENTATION=HTTP)") ? hit : "pass", net);

  run(f, "python-oracledb SQL CONNECT to FREE", sqlConnect, "pass", net);
  run(f, "SQL query without XML DB presentation", data("select 1 from dual"), "pass", net);
  run(f, "SQL query containing the field name but no value", data("select 'PRESENTATION' from dual"), "pass", net);
  run(f, "HTTP request without a TNS descriptor", "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", "pass", net);
  run(f, "harmless XML DB GET after a refused descriptor", harmlessGet, "pass", net);
  run(f, "the same bytes on another port", connect(), "pass", { dport: 1522 });
  run(f, "UDP cannot select XML DB here", connect(), "pass", { ...net, proto: 17 });
  run(f, "port knob follows a different listener", connect(), hit, { dport: 1522, knobs: { port: 1522 } });
  run(f, "empty payload", "", "pass", net);
  // The known cost: a query containing this exact text is reset.
  run(f, "SQL literal containing the XML DB descriptor field", data("select '(PRESENTATION=HTTP)' from dual"), hit, net);
  const deep = connect(field, { before: `(CID=(PROGRAM=${"a".repeat(6000)}))` });
  const parts = Array.from({ length: Math.ceil(deep.length / 1400) }, (_, i) => deep.subarray(i * 1400, (i + 1) * 1400));
  stream(f, "XML DB presentation after 6 kB of CID text", parts, hit, net);
  const cut = connect(), at = cut.indexOf(Buffer.from("PRESENTATION=HTTP")) + 10;
  stream(f, "a split field in the interpreter remains separate", [cut.subarray(0, at), cut.subarray(at)], "pass", net);
}

export const e2e = () => [
  { name: "XML DB HTTP presentation", raw: connect(), want: "cut" },
  { name: "case and whitespace spelling of XML DB HTTP", raw: connect("(presentation = \" http \" )"), want: "cut" },
  { name: "ordinary SQL connection", raw: sqlConnect, want: "served" },
  { name: "nearest refused presentation", raw: connect("(PRESENTATION=HTXP)"), want: "served" },
];

export async function kernel({ withPolicy, carried, blocked, segs, pad }) {
  await withPolicy({}, async () => {
    await carried("ordinary SQL CONNECT and query", [sqlConnect, data("select 1 from dual")]);
    await carried("large payload without an XML DB selector", segs(Buffer.alloc(300_000, 0x61)));
    await carried("SQL presentation near-neighbour", [connect("(PRESENTATION=HTXP)")]);
    await blocked("XML DB HTTP presentation", [connect()]);
    const q = connect(), at = q.indexOf(Buffer.from("PRESENTATION=HTTP")) + 10;
    await blocked("presentation name split across TCP segments", [q.subarray(0, at), q.subarray(at)]);
    await blocked("presentation after 6 kB of CID text", segs(connect(field, { before: `(CID=(PROGRAM=${pad(6000)}))` })));
  });
}
