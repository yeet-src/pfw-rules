/* Benign SIP requests based on RFC 3261 and RFC 3428.
 * The cases were not sent to FreeSWITCH. */
export const port = 5060;

const sip = (method, target) =>
  `${method} ${target} SIP/2.0\r\nTo: <${target}>\r\nContent-Length: 0\r\n\r\n`;

export default function ({ f, run }) {
  const tcp = { dport: port };
  const udp = { dport: port, proto: 17 };
  for (const target of ["sip:bob@example.org", "sip:bob@example.org:5060;transport=tcp", "sips:bob@example.org", "SIP:bob@example.org"]) {
    const request = sip("MESSAGE", target);
    run(f, `TCP MESSAGE to ${target}`, request, "rst(freeswitch_message)", tcp);
    run(f, `UDP MESSAGE to ${target}`, request, "drop(freeswitch_message)", udp);
  }
  for (const method of ["INVITE", "REGISTER", "OPTIONS"]) {
    run(f, method, sip(method, "sip:bob@example.org"), "pass", tcp);
    run(f, `UDP ${method}`, sip(method, "sip:bob@example.org"), "pass", udp);
  }
  run(f, "another port", sip("MESSAGE", "sip:bob@example.org"), "pass", { dport: 8080 });
}

export const e2e = () => [
  { name: "TCP MESSAGE", raw: Buffer.from(sip("MESSAGE", "sip:bob@example.org")), want: "cut" },
  { name: "TCP OPTIONS", raw: Buffer.from(sip("OPTIONS", "sip:bob@example.org")), want: "served" },
];
