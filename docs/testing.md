# Testing a policy

A policy that compiles has not been shown to do anything. Three tests show
it, and CI runs all of them on every push and pull request.

```sh
PFW_CORE=../pfw/.deps/pfw-core node test/run.mjs [policy ...]                 # anywhere
PFW_CORE=../pfw/.deps/pfw-core sh test/kernel-ns.sh [policy ...]              # Linux
PFW=/usr/local/bin/pfw sh test/in-namespace.sh node test/e2e.mjs [policy ...] # Linux, pfw installed
```

`PFW_CORE` is a pfw-core checkout. The one to test against is the one pfw
ships: build [pfw](https://github.com/yeet-src/pfw) with `make` and use its
`.deps/pfw-core`, which is what CI does. A newer pfw-core may accept a policy
that the released firewall will refuse: its regex automaton may hold 32,768
states where the released one holds 1,024.

## The interpreter: `test/run.mjs`

Runs each policy in pfw-core's reference interpreter, which executes the same
bytecode as the kernel over exactly the bytes it is handed. It checks that

- every `.pfc` compiles, without warnings, and opens with `@description`;
- every policy has a cases file, and the cases pass;
- every captured request in `test/fixtures/*.http` passes every policy, whole
  and cut into 1460-byte segments.

A policy `apps/name.pfc` has its cases in `test/cases/apps/name.mjs`:

```js
/* Which real server these spellings were checked against. */
export const port = 8080;

export default function ({ f, run, stream, get, post }) {
  const web = { dport: port };
  run(f, "the request it exists for", post("/bad/path", "", "x"), "rst(rule_name)", web);
  run(f, "an ordinary page", get("/"), "pass", web);
  stream(f, "split across segments", ["POST /bad", "/path HTTP/1.1\r\n\r\n"], "rst(rule_name)", web);
}
```

`run` gives the policy one buffer; `stream` gives it segments in order with
the connection's state carried between them. Keep segments no larger than a
real one (1460 bytes): the interpreter does not reassemble.

The fixtures are what real clients sent to a listener, byte for byte: curl,
python-requests, wget and node's `fetch`; an admin session on a real
WordPress, recorded through a proxy (`wordpress-*.http`); and the ClientHellos
of a dozen TLS stacks. Add to them when a policy touches a kind of request
they do not hold.

## The kernel: `test/kernel-ns.sh`

Loads each policy into the real XDP program and drives it over loopback TCP:
tokens split across segments, a signature kilobytes into a connection, a
300 kB upload that must arrive whole. This is the test for what only the
kernel has: reassembly, the window sliding, per-connection registers.

It runs in a network namespace of its own (`test/in-namespace.sh`), with its
own loopback, its own bpffs and its own yeetd, and removes all of it
afterwards. A firewall already up on the host, or another test run, is not
touched. Each policy is tested on its own default port, since that is the
port its `reassemble` follows. It needs Linux, sudo, yeet and yeetd, node 24
or newer, and a pfw-core with `bin/vm.bpf.o` built.

`test/kernel.mjs` is the test itself; run it directly only where loopback is
yours to attach to.

The firewall is loaded once for each policy and each setting of its knobs,
some 17 seconds a time, so every policy in a row takes 12 to 20 minutes.
CI does not run them in a row. `test/kernel-plan.mjs` reads what there is
from `test/kernel.mjs --list` and shares it among up to four runners by how
long each policy takes. A pull request loads only the policies it changes:
a policy, or its cases file, selects that policy, and a change to anything
they share (the test itself, a fixture, the workflow) selects them all, as
a push to master does. No list is kept, so a new policy needs nothing done.

```sh
node test/kernel-plan.mjs                                          # every policy, in shards
git diff --name-only master | node test/kernel-plan.mjs --changed   # what this change needs
```

A policy's kernel cases are in its own cases file, beside its others:
`test/cases/dir/name.mjs` exports `kernel`, and is tested on the `port` the
same file exports. `test/kernel.mjs` names no policy, so a new one adds to
no file that another change touches.

```js
export async function kernel({ withPolicy, carried, blocked, get, segs, pad }) {
  await withPolicy({}, async () => {
    await carried("ordinary pages", [get("/"), get("/about")]);
    await blocked("the path split across two segments", [`POST /bad`, `/path HTTP/1.1\r\nHost: t\r\n\r\n`]);
    await blocked("after 6 kB of padding", [`POST /bad;`, ...segs(pad(6000)), `/path HTTP/1.1\r\nHost: t\r\n\r\n`]);
  });
  await withPolicy({ strict: 1 }, async () => { /* the same policy with a knob set */ });
}
```

`withPolicy` loads the policy with the knobs given and runs the cases while
it is loaded. `carried` and `blocked` open one connection and send each
chunk as a segment of its own. `node test/kernel.mjs --list` runs every
`kernel` with the kernel left out and prints the cases' names: it works on
any machine, and shows that a cases file loads and builds its requests.

## End to end: `test/e2e.mjs`

The test an operator would recognise. It brings the firewall up with
`pfw up`, and for each policy runs `pfw apply -f`, checks `pfw status`, and
sends the requests in the cases file's `e2e` export at a server listening on
the policy's own port:

```js
export const e2e = ({ url, fixture }) => [
  { name: "the request it exists for", curl: ["-d", "x", `${url}/bad/path`], want: "cut" },
  { name: "an ordinary page", curl: [`${url}/`], want: "served" },
  { name: "bytes curl cannot send", raw: fixture("clienthello-openssl-tls10.bin"), want: "cut" },
  { name: "with a knob set", knobs: { strict: 1 }, curl: [`${url}/x`], want: "cut" },
];
```

`curl` gives a request as a real client would; `raw` is for what curl cannot
say, and `udp` sends one datagram. It also checks that applying the policy did not cost `pfw` its own
control connection, and that `pfw knob set port` moves the policy.

It changes the firewall it is pointed at, so on a machine you care about run
it through `test/in-namespace.sh`. It also runs a copy of the built service
whose state file is moved into a scratch directory: the service saves its
policy in `/var/lib/pfw/state.js`, which no network namespace hides, and
without that the test would write over the saved state of the host's own
firewall.

It needs a yeet login. yeet serves a login page in place of every route of a
host that is not logged in, the firewall's control route among them, and
logging in takes a route to yeet's servers that a namespace does not have. So:

- in CI it runs on the runner's own loopback, logged in with the
  `YEET_API_KEY` repository secret, and is skipped where there is none;
- in a namespace it works with a daemon that does not ask for a login, such as
  a development build of yeetd.

## Where the cases come from

From the software. A real server was asked where possible; the source-only
case is named below. Those answers and source checks are the cases:

| asked | what it showed |
|---|---|
| Tomcat 9.0 | which path spellings reach the same servlet |
| Liferay Portal 7.4.3.129-ga129 and 7.4.3.132-ga132, fixes 0c3ab89 and afd9e77, Tomcat 9.0.111 source, and fixed DXP 2025.Q1.5 | The Marketplace icon and blogs caption JSPs are registered under their module web contexts, read `iconURL` and `coverImageURL`, and the fixes escape those values. The fixed server answered 60 harmless route and parameter checks; `test/real/liferay.mjs` checks 6000 generated spellings against `apps/liferay-direct-jsp-xss.pfc` on every push. |
| GeoServer 2.28.5 and fix 4cac11f1 source; fixed GeoServer 2.28.6.1 with the WPS extension | WPS Execute query, form, XML and path spellings; charset and case normalization; refused neighbours. `test/real/geoserver.mjs` asks the fixed server and checks 6000 generated spellings against `apps/geoserver-wps-execute.pfc` on every push. |
| Zimbra proxy template before and at dcdfd49171fd; Debian NGINX 1.26.3; OnlyOffice `server.js` at zimbra-10.1.17 and zimbra-10.1.21; Express 4.21.2 | which `/zdocument/<server-id>/docbuilder` spellings the fixed proxy blocks, and which methods the DocService route registers (`test/fixtures/zimbra-*-answers.json`). Complete Zimbra Network Edition was not run; the source and harmless proxy/route requests support `apps/zimbra-docbuilder.pfc`. |
| Zimbra proxy template before and at dcdfd49171fd; OnlyOffice `server.js` and `canvasservice.js` at zimbra-10.1.17 and zimbra-10.1.21; Express 4.17.1 and NGINX 1.26.3 parsing source | The public proxy rewrites `/zdocument/<server-id>/downloadas/<docid>` to OnlyOffice's POST route, whose handler dispatches `save` and `savefromorigin` from `cmd` in the query. A local NGINX + Express route model answered 11 accepted and six refused harmless spellings. `apps/zimbra-downloadas.pfc` rests on source alone as product verification: no complete Zimbra Network Edition release was run, so no differential fuzz or saved product answers exist. |
| WP Rocket v3.24.1/v3.24.2 source, WordPress 6.9, Debian PHP 8.4.28 | The beacon action registration, WordPress dispatch, and query/form/multipart parsing for `cms/wp-rocket-beacon.pfc` (`test/fixtures/wp-rocket-php-8.4.28-answers.json`); no packaged fixed WP Rocket release was run, so no differential fuzz script or saved server answers exist |
| PHP 8.3 under Apache 2.4 | which multipart spellings are parsed, and how deep names nest |
| Log4j 2.14.1 | which strings make the logger open a connection (`test/fixtures/log4j-2.14.1-lookups.json`) |
| FastAPI on uvicorn | how paths are routed, queries decoded and header lines parsed |
| CircleCI MCP Server 0.19.2 from npm, and 0.19.1/fix source | which harmless `/mcp` route spellings the fixed server accepts; 4000 generated requests checked against `ai/circleci-mcp-remote.pfc`, seed 20261214 (`test/real/circleci.mjs`). |
| Apache 2.4 with mod_php | which path spellings execute a PHP file |
| nginx 1.27, httpd 2.4.71 | how cleartext HTTP/2 is started |
| `unserialize()` in PHP 8.3 | which strings become an object, and through which transports |
| Struts 2.3.28 on Jetty | which spellings of the `method:` prefix are read, and from where |
| Plex Media Server 1.43.5 | which spellings of the `protocol` parameter a timeline subscription reads |
| Oracle AI Database 26ai Free 23.26.4.0.0, Docker Hub `gvenzl/oracle-free:23.26.4-slim-faststart` at digest `sha256:68da94daa0243ff60bb8d595f3152bf8c8c228a95579680196f55c6482137e65` | A harmless TNS CONNECT followed by GET / returns HTTP 401 from XML DB for accepted `PRESENTATION=HTTP` descriptor spellings. `test/real/oracle.mjs` asks the fixed listener again in CI and compares generated spellings to `apps/oracle-xdb-listener.pfc`. Oracle's listener source was unavailable, and no affected version or exploit was run. |
| ProFTPD 1.3.8 with mod_copy | which spellings of `SITE CPFR` it recognises, and the Telnet bytes it strips |
| OpenJDK 17's Base64 decoders | that the Java4Shell shape is never valid Base64 |
| Spiral 3.17.0/3.17.1 source, PHP 8.4.28's cookie parser and RoadRunner's handler source | the default `sid` name, fixed validator's alphabet, percent-decode behavior, PHP duplicate cookie order and name case; a complete Spiral server was not run because Packagist was unreachable |
| Linux's NFS client and nfsd | what a mount's CREATE_SESSION asks for, and how nfsd frames a call: fragments, the tag's limit, long credentials |
| openssl 3.6, curl, python, node | the ClientHellos they send (`test/fixtures/clienthello-*.bin`) |

Eight of these are asked again on every push, by the scripts in `test/real/`.
The `real-servers` job starts Struts 2.3.28, ProFTPD, Plex Media Server and
fixed GeoServer 2.28.6.1, fixed Oracle 23.26.4 and fixed Liferay DXP 2025.Q1.5
in containers, and CircleCI
MCP Server 0.19.2 from npm. Harmless requests ask which spellings each reads: an unknown method, an
incomplete WPS operation, a refused protocol, a command requiring login, a
direct JSP with an example.invalid URL, an XML DB GET without Authorization
through Oracle Net, or
a DELETE naming an MCP route. In the same job the
runner's own kernel serves an export and mounts it, as NFSv4.1 and as 4.2,
through a relay that keeps what the client sent: the session it asks for has
to stay above the floor `apps/nfsd-session-cache.pfc` sets, or the policy
would cut every mount. When a server or a client starts behaving differently,
its job fails.

```sh
docker run -d -p 8080:8080 vulhub/struts2:2.3.28 && node test/real/struts.mjs 8080
sudo node test/real/nfs.mjs 2049   # Linux, with nfsd exporting an fsid=0 directory to 127.0.0.1, `insecure`
```

Where there is no Docker, as on the machine an agent writes a policy on,
`tools/image.mjs` runs the same image without it. `pull` fetches the image's
layers from its registry and unpacks them; `enter` writes a script that
starts the server as the image would, with the unpacked directory as its `/`.
It needs no root: a user namespace makes the caller root over those files
alone, and nothing outside the directory is written.

```sh
node tools/image.mjs pull docker.osgeo.org/geoserver:2.28.6.1 /workspace/geoserver
node tools/image.mjs enter /workspace/geoserver && sh /workspace/geoserver/.start.sh &
```

A script can also put spellings nobody thought of to its server.
`test/real/fuzz.mjs` makes a few thousand from the plain name, by a
generator with a seed: letters in the other case, percent-encoded once and
twice, with a plus, a space, a semicolon or a NUL before them, doubled,
dropped. `differ` sends each to the server and runs the same spelling
through the policy in pfw-core's interpreter. One the server reads and the
policy passes is a way round the policy, and fails the script.
`test/real/struts.mjs` does this for the `method:` prefix, in a query, a
form body and a multipart field name:

```sh
PFW_CORE=../pfw-core node test/real/struts.mjs 8080             # FUZZ=0 leaves it out; SEED and FUZZ change the run
# fuzz runtimes/struts-method-prefix.pfc: seed 20261211, sent 4000, the server read 47, of which the policy reset 47 and missed 0; reset though not read 86
```

The server is asked with something harmless (for Struts, a method the action
does not have) and the policy is shown the same spelling carrying what it
exists to reset. Most of what the generator makes no server reads; the line
says how many it did, which is how much was tested.

None of this is a run of an exploit against a vulnerable build. It shows that
a policy resets the request shapes the software accepts and the advisory
describes; it does not show that no other shape reaches the bug.
