/* Source check: UnrealIRCd 6.2.7 parent 59546a2 parses a raw IRCv3 tag,
 * unescapes its name and value, then validates the label. Fix 05b5f5f
 * rejects decoded delimiters. No affected version or malicious tag was run.
 * All reset cases use the benign unknown escape \z, decoded to plain z. */
export const port = 6667;

export default function ({ f, run }) {
  const irc = { dport: port };
  const cut = (label, line) => run(f, label, line, 'rst(unrealircd_label_escape)', irc);
  const pass = (label, line) => run(f, label, line, 'pass', irc);
  const cmd = (tags) => `${tags} PING :test.example\r\n`;

  cut('a benign unknown escape in the first label', cmd('@label=ab\\z'));
  cut('a benign unknown escape at the start of the value', cmd('@label=\\zab'));
  cut('a benign unknown escape at the end of the value', cmd('@label=ab\\z'));
  cut('the label after an ordinary tag', cmd('@time=2026-12-11;label=ab\\z'));
  cut('the label after two ordinary tags', cmd('@time=now;batch=1;label=ab\\z'));
  cut('spaces before the tag list', `  ${cmd('@label=ab\\z')}`);
  cut('after a CAP negotiation on one connection', `CAP REQ :batch labeled-response\r\n${cmd('@label=ab\\z')}`);
  cut('after registration on one connection', `NICK guest\r\nUSER guest 0 * :Guest\r\n${cmd('@label=ab\\z')}`);
  cut('another harmless escape letter', cmd('@label=ab\\Q'));
  cut('an escaped name and escaped value', cmd('@l\\abel=ab\\z'));
  cut('a 300-byte earlier tag value', cmd(`@padding=${'a'.repeat(300)};label=ab\\z`));
  cut('a 1000-byte earlier tag value', cmd(`@padding=${'a'.repeat(1000)};label=ab\\z`));
  cut('a second command on a keep-alive connection', `PING :one\r\n${cmd('@label=ab\\z')}`);
  cut('a label on WHOIS', '@label=ab\\z WHOIS guest\r\n');
  cut('a label on ISON', '@label=ab\\z ISON guest\r\n');
  for (let i = 0; i < 5; i++) {
    const name = 'label'.slice(0, i) + '\\' + 'label'.slice(i);
    cut(`name letter ${i + 1} escaped`, cmd(`@${name}=ab\\z`));
    cut(`name letter ${i + 1} escaped after another tag`, cmd(`@time=now;${name}=ab\\z`));
  }

  pass('CAP LS and registration', 'CAP LS 302\r\nNICK guest\r\nUSER guest 0 * :Guest\r\n');
  pass('CAP REQ for the two features', 'CAP REQ :batch labeled-response\r\nCAP END\r\n');
  pass('PING and PONG', 'PING :server.example\r\nPONG :server.example\r\n');
  pass('joining a channel', 'JOIN #general\r\n');
  pass('chat to a channel', 'PRIVMSG #general :hello world\r\n');
  pass('a notice to a user', 'NOTICE guest :hello world\r\n');
  pass('listing channels', 'LIST\r\n');
  pass('WHOIS', 'WHOIS guest\r\n');
  pass('ISON', 'ISON guest\r\n');
  pass('normal alphanumeric label', cmd('@label=request42'));
  pass('a label with hyphens and underscores', cmd('@label=req-42_ab'));
  pass('a label with a colon', cmd('@label=req:42'));
  pass('a label after another tag', cmd('@time=now;label=request42'));
  pass('a harmless escaped letter in the name', cmd('@l\\abel=request42'));
  pass('the name escaped after another tag', cmd('@time=now;l\\abel=request42'));
  pass('the name in upper case is different', cmd('@Label=ab\\z'));
  pass('the value on a different tag', cmd('@notlabel=ab\\z'));
  pass('percent text is not decoded by IRC', cmd('@label=ab%5cz'));
  pass('plus is not a space in IRC', cmd('@label=ab+z'));
  pass('a semicolon starts another tag', cmd('@label=ab;other=foo'));
  pass('a chat message mentioning a label', 'PRIVMSG #general :@label=ab\r\n');
  pass('a chat message mentioning a backslash without a tag', 'PRIVMSG #general :label=ab\\z\r\n');
  pass('a command with 300 bytes of ordinary tags', cmd(`@padding=${'a'.repeat(300)};label=request42`));
  run(f, 'another port', cmd('@label=ab\\z'), 'pass', { dport: 6697 });
  run(f, 'port knob', cmd('@label=ab\\z'), 'rst(unrealircd_label_escape)', { dport: 6697, knobs: { port: 6697 } });
}

export const e2e = () => [
  { name: 'benign unknown escape in label', raw: Buffer.from('@label=ab\\z PING :test.example\r\n'), want: 'cut' },
  { name: 'label after another tag', raw: Buffer.from('@time=now;label=ab\\z PING :test.example\r\n'), want: 'cut' },
  { name: 'ordinary labeled command', raw: Buffer.from('@label=request42 PING :test.example\r\n'), want: 'served' },
  { name: 'ordinary IRC command', raw: Buffer.from('PING :test.example\r\n'), want: 'served' },
];

/* In the kernel: test/kernel.mjs loads the policy into the real program and
 * sends these over loopback TCP, each chunk a segment of its own. */
export async function kernel({ withPolicy, carried, blocked, segs, pad }) {
  await withPolicy({}, async () => {
    const labeled = (value) => `@label=${value} PING :t\r\n`;
    await carried("ordinary IRC registration and labeled commands", ["CAP LS 302\r\nNICK guest\r\nUSER guest 0 * :Guest\r\n", labeled("request42"), "JOIN #general\r\n", "PRIVMSG #general :hello\r\n"]);
    await carried("300 kB of ordinary IRC commands", segs("PING :abcdefghijklmnopqrstuvwx\r\n".repeat(10_000)));
    await blocked("a harmless unknown escape in a label", [labeled("ab\\z")]);
    await blocked("the label name split across TCP segments", ["@la", "bel=ab\\z PING :t\r\n"]);
    await blocked("the value split just before its escape", ["@label=ab", "\\z PING :t\r\n"]);
    await blocked("an escaped letter in the name split across segments", ["@time=now;l\\a", "bel=ab\\z PING :t\r\n"]);
    await blocked("the name after 300 bytes in another tag value", [`@padding=${pad(300)};label=ab\\z PING :t\r\n`]);
    await blocked("the padded tags split before the name", [`@padding=${pad(300)};la`, "bel=ab\\z PING :t\r\n"]);
    await blocked("after 12 kB of ordinary commands", [...segs("PING :abcdefghijklmnopqrstuvwx\r\n".repeat(400)), labeled("ab\\z")]);
  });
}
