# pfw-rules

Policies for the [pfw](https://github.com/yeet-src/pfw) firewall: virtual
patches for remote-code-execution bugs, mostly those being exploited now, and a
few rules about HTTP itself. Each one is a pfw-C program that runs at XDP,
before a packet reaches the server.

```sh
pfw remote add rules git@github.com:yeet-src/pfw-rules.git
pfw pull                      # fetch, and see what changed
pfw ls                        # every policy, with what it is for
pfw apply rules:runtimes/php2shell.pfc
pfw knob set port 8080        # each policy guards one port; this is how to say which
```

## Which one do I need

Start from what the host runs. The firewall enforces one policy at a time, so
pick the one for the thing you cannot upgrade yet.

| the host runs | policy |
|---|---|
| PHP, any application | `runtimes/php2shell.pfc` |
| WordPress or Drupal | `cms/installers.pfc`; for plugins that unserialize input, `cms/php-object-injection.pfc` |
| WordPress with WP Rocket 3.15–3.24.1 | `cms/wp-rocket-beacon.pfc` |
| WordPress with LocateAndFilter through 1.7.1 | `cms/locateandfilter-preview.pfc` |
| Node.js | `runtimes/node2shell.pfc` |
| Next.js 15 or 16, or React Server Components | `runtimes/react2shell.pfc` |
| Ruby: Rails, Sinatra or any Rack app | `runtimes/ruby2shell.pfc` |
| Spiral Framework with file-backed sessions | `runtimes/spiral-session.pfc` |
| Java, any application | `runtimes/java4shell.pfc`; with an old Log4j, `runtimes/log4shell.pfc`; on Tomcat, `runtimes/tomcat-strict-path.pfc` |
| Confluence Data Center | `apps/confluence-remote-api.pfc` |
| Grafana before 13.3.2, 13.2.7, 13.1.11, 13.0.14 or 12.4.16 | `apps/grafana-secrets.pfc` |
| a network-exposed Vite 6, 7 or 8 dev server | `apps/vite-virtual-modules.pfc` |
| UnrealIRCd 6 on a plaintext IRC client port | `apps/unrealircd-label.pfc` |
| Apache Roller | `apps/roller-xmlrpc.pfc` |
| Liferay Portal or DXP with Marketplace App Manager or blogs | `apps/liferay-direct-jsp-xss.pfc` |
| Zimbra Network Edition with OnlyOffice Document Editing | `apps/zimbra-docbuilder.pfc`, `apps/zimbra-downloadas.pfc` |
| GeoServer before 2.27.7, 2.28.6 or 3.0.2 | `apps/geoserver-stored-query.pfc` |
| GeoServer with WPS and native GDAL before 2.27.7, 2.28.6 or 3.0.2 | `apps/geoserver-wps-execute.pfc` |
| Struts 2 with Dynamic Method Invocation on | `runtimes/struts-method-prefix.pfc` |
| Plex Media Server | `apps/plex-timeline-protocol.pfc` |
| Oracle Database with XML DB HTTP through Oracle Net | `apps/oracle-xdb-listener.pfc` |
| ONLYOFFICE Document Server | `apps/onlyoffice-encrypted-upload.pfc` |
| AhsayCBS | `apps/ahsaycbs-update-receivers.pfc` |
| FreeSWITCH with inbound SIP chat enabled | `apps/freeswitch-sip-message.pfc` |
| ProFTPD with mod_copy | `ftp/proftpd-mod-copy.pfc` |
| a Linux NFS server (nfsd) on a kernel without the November 2026 fixes | `apps/nfsd-session-cache.pfc` |
| Nextcloud with the built-in Collabora server | `apps/nextcloud-builtin-code.pfc` |
| a legacy ASP.NET site using Idunno.AntiCsrf | `runtimes/aspnet-anticsrf.pfc` |
| nginx or Apache httpd with HTTP/2 or HTTP/3 on | `http/h2c.pfc`, `http/quic.pfc` |
| LiteLLM, GPUStack or MONAI Label | the policy of that name under `ai/` |
| CircleCI MCP Server in shared-token remote mode | `ai/circleci-mcp-remote.pfc` |
| any TLS listener | `tls/legacy-clients.pfc` |
| none of these, or not sure yet | `baseline/pass.pfc`: attached and counting, blocking nothing |

Then, in order:

```sh
pfw ls                          # find it, and its number
pfw shadow                      # dry run: count what it would block, block nothing
pfw apply NUMBER
pfw knob set port 8080          # if the service is not on the policy's default port
pfw status                      # "would block N": look at it under real traffic
pfw unshadow                    # enforce
```

## The rules

Every policy resets the connection that carries what it names and passes
everything else (the one about UDP drops instead). None of them bans a source
address.

### Applications

One product, one endpoint, one bug.

| policy | shields | what it resets | port |
|---|---|---|---|
| [`apps/confluence-remote-api.pfc`](apps/confluence-remote-api.pfc) | Confluence Data Center 1.x–9.x with the Remote API on. CVE-2026-90436, Apache Axis 1.x. In CISA KEV. | Requests for the SOAP API (`soap-axis1`) and the XML-RPC API (`/rpc/xmlrpc`). | 8090 |
| [`apps/roller-xmlrpc.pfc`](apps/roller-xmlrpc.pfc) | Apache Roller 4.0.0–6.1.4. CVE-2026-129448. In CISA KEV. | Requests for `/roller-services/xmlrpc`. | 8080 |
| [`apps/liferay-direct-jsp-xss.pfc`](apps/liferay-direct-jsp-xss.pfc) | Liferay Portal and DXP with the affected Marketplace App Manager or blogs modules. CVE-2025-4388, CVE-2025-4576. Both in CISA KEV. | Direct requests for Marketplace App Manager's `icon.jsp` or blogs' `entry_cover_image_caption.jsp`, including harmless ones; unrelated traffic carrying both names in either pair also stops. | 8080 |
| [`apps/zimbra-docbuilder.pfc`](apps/zimbra-docbuilder.pfc) | Zimbra Network Edition 10.1.16–10.1.20 with OnlyOffice Document Editing. CVE-2026-93646. | Connections carrying `/zdocument/` and `/docbuilder`, including encoded path letters. | 80 |
| [`apps/zimbra-downloadas.pfc`](apps/zimbra-downloadas.pfc) | Zimbra Network Edition with OnlyOffice Document Editing. CVE-2026-93643 and CVE-2026-93644; source verified at 10.1.17 and 10.1.21. | Connections carrying `/zdocument/` and `/downloadas`, including encoded path letters. Legitimate document saves and exports stop. | 80 |
| [`apps/nextcloud-builtin-code.pfc`](apps/nextcloud-builtin-code.pfc) | Nextcloud's built-in Collabora server (richdocumentscode) before 26.4.303. CVE-2026-110447. In CISA KEV. | Requests for the app's `proxy.php`. | 80 |
| [`apps/plex-timeline-protocol.pfc`](apps/plex-timeline-protocol.pfc) | Plex Media Server before 1.43.3.10861. CVE-2026-96652, the first step of the Plex2Shell chain. In CISA KEV. | Requests whose `protocol` parameter holds more than a bare word: a colon, a slash, a percent sign. | 32400 |
| [`apps/oracle-xdb-listener.pfc`](apps/oracle-xdb-listener.pfc) | Oracle Database 19.3–19.32, 21.3–21.24 and 23.4.0–23.26.3 with XML DB HTTP through the Oracle Net listener. CVE-2026-127507. | Oracle Net connections selecting the XML DB HTTP presentation. XML DB HTTP and WebDAV through the listener stop; ordinary SQL connections pass, but a SQL payload containing the same descriptor text is reset. Direct XML DB HTTP/HTTPS ports are outside this policy. | 1521 |
| [`apps/onlyoffice-encrypted-upload.pfc`](apps/onlyoffice-encrypted-upload.pfc) | ONLYOFFICE Document Server 5.1.5–5.6.2. CVE-2021-3199. In CISA KEV. | Uploads that begin `ENCRYPTED;` and then name anything but a file extension; with `strict` set, compressed and chunked request bodies as well. | 80 |
| [`apps/nfsd-session-cache.pfc`](apps/nfsd-session-cache.pfc) | The Linux kernel's NFS server serving NFSv4.1 or 4.2, from 3.16 until 5.10.275, 5.15.226, 6.1.193, 6.6.163, 6.12.117, 6.18.61 and 7.3.2. CVE-2026-99362 (NFS2ROOT). | NFSv4.1 sessions whose CREATE_SESSION asks for a cached reply under 2560 bytes, wherever in a COMPOUND it stands (Linux's client asks for 7584, and nfsd keeps at most 2128); calls sent as several RPC fragments, or with a credential over 400 bytes. | 2049 |
| [`apps/ahsaycbs-update-receivers.pfc`](apps/ahsaycbs-update-receivers.pfc) | AhsayCBS up to 9.15.2.69 and 10.3.4.44. CVE-2026-105134. In CISA KEV. | Requests that name `UpdateReceivers`, the replication endpoint the exploit chain ends in. | 80 |
| [`apps/freeswitch-sip-message.pfc`](apps/freeswitch-sip-message.pfc) | FreeSWITCH through 1.11.2 with inbound SIP chat enabled. CVE-2026-116779. In CISA KEV. | Resets plaintext TCP and drops UDP carrying SIP MESSAGE to a SIP URI. | 5060 |
| [`apps/grafana-secrets.pfc`](apps/grafana-secrets.pfc) | Grafana before 13.3.2, 13.2.7, 13.1.11, 13.0.14, 12.4.16. CVE-2026-107561, CVE-2026-88960; Grafana has not said which ID is which fix, so both are covered. | Any request carrying a `login_error` cookie, which `/login` decrypted and displayed; tests of a saved contact point, which could carry its stored secrets elsewhere. | 3000 |
| [`apps/vite-virtual-modules.pfc`](apps/vite-virtual-modules.pfc) | Network-exposed Vite dev servers: 6 before 6.4.6, 7 before 7.3.8, and affected 8.x branches (see policy). CVE-2026-140097. | GET or HEAD for the two unsafe `/@id/` virtual module IDs. This can stop development pages that import them. | 5173 |
| [`apps/unrealircd-label.pfc`](apps/unrealircd-label.pfc) | UnrealIRCd 6.0.0–6.2.7 on a plaintext IRC client listener. CVE-2026-114713. In CISA KEV. | IRC commands with a backslash escape in a `label` message tag. Benign escaped labels also stop. | 6667 |
| [`apps/geoserver-stored-query.pfc`](apps/geoserver-stored-query.pfc) | GeoServer before 2.27.7, 2.28.6, 3.0.2. CVE-2026-129243, CVE-2026-120705, two steps of one chain. Both in CISA KEV. | A `service` parameter or XML attribute holding a slash (`service=x/WFS`); an `ID` parameter holding `<`; XML bodies with a `StoredQuery` element; XML in UTF-16, UCS-4 or EBCDIC; with `strict` set, chunked, compressed and multipart requests as well. | 8080 |
| [`apps/geoserver-wps-execute.pfc`](apps/geoserver-wps-execute.pfc) | GeoServer before 2.27.7, 2.28.6, 3.0.2 with WPS and native GDAL. CVE-2026-120706. In CISA KEV. | WPS Execute by query, form, XML or operation path, including XML in UTF-16, UCS-4 and CP037. Legitimate WPS Execute jobs stop. | 8080 |

### AI tooling

| policy | shields | what it resets | port |
|---|---|---|---|
| [`ai/monai-label.pfc`](ai/monai-label.pfc) | MONAI Label 0.8.5 and earlier. CVE-2026-133968. In CISA KEV. | `/datastore/` requests whose query holds `..`, a slash, a backslash or an encoded dot. | 8000 |
| [`ai/litellm-guardrails.pfc`](ai/litellm-guardrails.pfc) | LiteLLM 1.81.8 up to 1.83.10. CVE-2026-40217. In CISA KEV. | `POST /guardrails/test_custom_code`. | 4000 |
| [`ai/gpustack-real-ip.pfc`](ai/gpustack-real-ip.pfc) | GPUStack before 2.2.0. CVE-2026-102895. In CISA KEV. | Requests that bring their own `X-GPUStack-Real-IP` header, which GPUStack trusts to mean "from localhost". | 80 |
| [`ai/circleci-mcp-remote.pfc`](ai/circleci-mcp-remote.pfc) | CircleCI MCP Server 0.16.1–0.19.1 in unauthenticated shared-token remote mode. CVE-2026-95858. | POSTs carrying an `/mcp` path token; with `trust_loopback=1`, IPv4 loopback is allowed. | 8000 |

### Content management

| policy | shields | what it resets | port |
|---|---|---|---|
| [`cms/installers.pfc`](cms/installers.pfc) | Drupal before 10.6.23, 11.3.23, 11.4.14 (CVE-2026-132165, CVE-2026-136716) and WordPress before 7.1.4 (CVE-2026-119977). All in CISA KEV. | Requests for `install.php`, and for anything under `/wp-content/upgrade/`. | 80 |
| [`cms/wp-rocket-beacon.pfc`](cms/wp-rocket-beacon.pfc) | WP Rocket 3.15–3.24.1 with CSS background LazyLoad or Self-host Google Fonts enabled. CVE-2026-125812; active exploitation reported by Patchstack. | POSTs on WordPress admin-ajax.php that name the rocket_beacon action; all legitimate beacon reports stop too. | 80 |
| [`cms/php-object-injection.pfc`](cms/php-object-injection.pfc) | WordPress plugins and other PHP code that unserializes request data: Simple Shopping Cart (CVE-2026-131782), APCu Manager (CVE-2026-131754), and the class of bug. | A serialized PHP object (`O:n:"` or `C:n:"`), raw, percent-encoded or base64. | 80 |
| [`cms/locateandfilter-preview.pfc`](cms/locateandfilter-preview.pfc) | LocateAndFilter for WordPress through 1.7.1. CVE-2026-116625. | Requests for `locate-and-filter-preview.php`, stopping the direct preview-script step of the reported chain. | 80 |

### Runtimes

A language runtime, library or server that every application on it shares.

| policy | shields | what it resets | port |
|---|---|---|---|
| [`runtimes/php2shell.pfc`](runtimes/php2shell.pfc) | PHP before 8.2.35, 8.3.36, 8.4.27, 8.5.12. CVE-2026-109618, CVE-2026-109619. In CISA KEV. | The `PHP_SESSION_UPLOAD_PROGRESS` field; multipart with `Transfer-Encoding`; field names nested eight deep; optionally all multipart. | 80 |
| [`runtimes/node2shell.pfc`](runtimes/node2shell.pfc) | Node.js before 22.23.4, 24.22.1, 26.12.1. CVE-2026-111497, the bundled Brotli decoder. In CISA KEV. | Requests whose body is Brotli-compressed: a `Content-Encoding` header whose whole value is `br`. | 3000 |
| [`runtimes/react2shell.pfc`](runtimes/react2shell.pfc) | React Server Components 19.0.0–19.2.0; Next.js app router 15.0.0–16.0.6. CVE-2025-55182. In CISA KEV. | A reference that walks to `constructor` or `__proto__`; a JSON `\u` escape of a character that spells one, also in UTF-16LE; any `Transfer-Encoding`. | 3000 |
| [`runtimes/ruby2shell.pfc`](runtimes/ruby2shell.pfc) | Ruby before 3.3.14, 3.4.13, 4.0.10, under Rack. CVE-2026-132825, the case-mapping overflow. | Multipart fields whose own `Content-Type` is `text/plain` with a legacy single-byte `charset` (ISO-8859-x, Windows-125x), however padded. | 3000 |
| [`runtimes/java4shell.pfc`](runtimes/java4shell.pfc) | OpenJDK 17.0.6+, 21, 25, 27 on x86-64 with AVX-512 VBMI. CVE-2026-114938. | Base64 of the one shape that reaches the decoder bug: a 1–3 character tail ending in `=` after whole 64-character blocks. No encoder produces it. | 8080 |
| [`runtimes/aspnet-anticsrf.pfc`](runtimes/aspnet-anticsrf.pfc) | Idunno.AntiCsrf 0.9.1, an abandoned ASP.NET library. CVE-2026-131914. Exploited; there will be no fix. | A `__CSRFTOKEN` form field holding anything but the serialized string the module itself writes. | 80 |
| [`runtimes/spiral-session.pfc`](runtimes/spiral-session.pfc) | Spiral Framework/session before 3.13.1 and 3.14.0–3.17.0 with file-backed sessions. CVE-2026-77402. | A default `sid` cookie containing a byte outside the fixed ID alphabet, or more than 128 raw bytes. | 8080 |
| [`runtimes/struts-method-prefix.pfc`](runtimes/struts-method-prefix.pfc) | Struts 2.3.20–2.3.28 with Dynamic Method Invocation on. CVE-2016-3081 (S2-032). In CISA KEV. | A `method:` parameter or multipart field followed by anything that is not a method name. | 8080 |
| [`runtimes/log4shell.pfc`](runtimes/log4shell.pfc) | Log4j 2.0-beta9–2.14.1. CVE-2021-44228, CVE-2021-45046. | `${jndi`, `${` with a built-in lookup name, and `${name:-value}`, raw, percent-encoded or as JSON `\u` escapes. | 8080 |
| [`runtimes/tomcat-strict-path.pfc`](runtimes/tomcat-strict-path.pfc) | Any application on Tomcat. Hardening, no single CVE. | Paths Tomcat rewrites before routing: `;parameters`, `//`, `/./`, `/../`, percent-encoded letters. | 8080 |

### HTTP

| policy | shields | what it resets | port |
|---|---|---|---|
| [`http/h2c.pfc`](http/h2c.pfc) | nginx 1.9.5–1.31.8 and Apache httpd 2.4.55–2.4.70 with HTTP/2. CVE-2026-123007, CVE-2026-123633, CVE-2026-119618. | Cleartext HTTP/2: the client preface and the `Upgrade: h2c` handshake. | 80 |
| [`http/quic.pfc`](http/quic.pfc) | nginx 1.25.0–1.31.8 with HTTP/3 enabled. CVE-2026-121810. | QUIC handshakes over UDP, so HTTP/3 never starts and clients use TCP. It drops; UDP has no reset. | 443/udp |
| [`http/crawlers.pfc`](http/crawlers.pfc) | A site that does not want to be crawled for training. | Requests from GPTBot, ClaudeBot and Bytespider, by user-agent. | 80 |

### FTP

| policy | shields | what it resets | port |
|---|---|---|---|
| [`ftp/proftpd-mod-copy.pfc`](ftp/proftpd-mod-copy.pfc) | ProFTPD 1.3.5 with mod_copy. CVE-2015-3306. In CISA KEV. | Control connections that send `SITE CPFR` or `SITE CPTO`, in any case, with Telnet control bytes between the letters or without. | 21 |

### TLS

| policy | shields | what it resets | port |
|---|---|---|---|
| [`tls/legacy-clients.pfc`](tls/legacy-clients.pfc) | Any TLS listener. Hardening: the protocol versions RFC 8996 deprecates. | Handshakes from clients offering at most SSLv3, TLS 1.0 or 1.1; with `suites` set, also those offering a NULL, RC4 or EXPORT suite. | 443 |

### Baseline

| policy | what it does |
|---|---|
| [`baseline/pass.pfc`](baseline/pass.pfc) | Passes everything: the firewall attached and counting, deciding nothing. The one to fall back to. |

The port is each policy's default; `pfw knob set port N` changes it, with one
caveat. A policy that reads a stream follows connections only on its default
port, so on another port a signature split across two packets is missed: for
that, change the number on its `reassemble` line as well. The other knobs,
and what each rule is called in `pfw status`, are in the comments at the top
of the policy, which `pfw ls` prints.

## Before applying one

**They are stopgaps.** A virtual patch narrows what reaches the vulnerable
code until the software is upgraded. Each policy says in its comments which
request shapes it does not cover. Upgrade anyway.

**Plaintext HTTP/1 only.** A policy reads the bytes on the wire, so it belongs
on the hop behind the TLS terminator. It sees nothing on a TLS port, over
HTTP/2, on a FastCGI socket or on an AJP port. Two are exceptions:
`tls/legacy-clients.pfc` reads the one part of TLS that is in the clear, the
handshake, and `ftp/proftpd-mod-copy.pfc` reads an FTP control connection,
until the client turns TLS on with `AUTH TLS`. `apps/nfsd-session-cache.pfc`
is not about HTTP at all: it reads the RPC calls of NFS.
`apps/oracle-xdb-listener.pfc` reads plaintext Oracle Net CONNECT descriptors
on the database listener port; it cannot see inside TLS-protected connections.

**Applying one resets the connections it guards.** Connections already open
on the policy's port are reset when it is applied, because a stream first seen
half-way cannot be judged. Connections on other ports are not touched.

**One at a time.** The firewall runs a single policy. A host that needs two
of these cannot have both yet.

**Each has a cost, and it is written down.** The endpoint blocks stop the
legitimate use of that endpoint: blog clients that post to Roller over
XML-RPC, WP Rocket beacon reports for page optimizations, Confluence SOAP
integrations, the guardrail tester in LiteLLM's admin
UI, XML DB HTTP and WebDAV through Oracle Net, document editing through Nextcloud's built-in Collabora, changes to an
AhsayCBS replication, LocateAndFilter map previews, public DocBuilder use in
Zimbra, document saves and exports through Zimbra's DownloadAs route, file
copies over FTP with mod_copy, the "Test" button on a saved Grafana contact point. `geoserver-stored-query` resets
every stored query called by POST with an XML body, and XML bodies in UTF-16. `react2shell` resets chunked uploads
to its port. `ruby2shell` resets multipart text fields labelled ISO-8859-1,
which Apache HttpClient sends by default. `log4shell` resets
`${HOME:-/root}` in a posted shell script. `h2c` breaks a port that is meant
to carry cleartext HTTP/2, gRPC above all. Read the policy's comments for its
own list, and for the knob that relaxes it.

## How far each has been tested

CI runs three tests on every push, against pfw as it is built that day:

- **the interpreter**: each policy's cases in pfw-core's reference interpreter;
- **the kernel**: each policy loaded into the real XDP program and driven over
  loopback TCP, with signatures split across segments and deep into streams;
- **end to end**: the firewall brought up with `pfw up`, each policy enforced
  with `pfw apply -f`, and real `curl` requests sent at a real server. The
  ones a policy names must be cut off, an ordinary one must be served, and
  `pfw knob set port` must move it.

The cases come from running the named software or reading its source, as each row says:

| policy | checked against |
|---|---|
| `confluence-remote-api`, `roller-xmlrpc`, `tomcat-strict-path` | Tomcat 9.0: which path spellings reach the same servlet. Confluence and Roller themselves were not run. |
| `zimbra-docbuilder` | Zimbra's proxy template before and at fix commit dcdfd49171fd; OnlyOffice's `server.js` at tags zimbra-10.1.17 and zimbra-10.1.21; harmless URI spellings sent to Debian NGINX 1.26.3 configured with the vendor's location expressions, and method and route spellings sent to Express 4.21.2. Their replies are in `test/fixtures/zimbra-*-answers.json`; complete Zimbra Network Edition was not run. |
| `zimbra-downloadas` | Source only for the product: Zimbra's proxy template before and at dcdfd49171fd, OnlyOffice's route and command handler at zimbra-10.1.17 and zimbra-10.1.21, Express 4.17.1's route defaults, and NGINX 1.26.3 URI parsing. A local NGINX + Express route model answered 11 accepted and six refused harmless spellings. Complete Zimbra Network Edition was not run, so no server differential fuzz was possible. |
| `installers`, `nextcloud-builtin-code` | Apache 2.4 with mod_php, which the official Drupal, WordPress and Nextcloud images run: which path spellings execute a PHP file. None of the three products was run, and nginx with PHP-FPM was not checked. For CVE-2026-136716, compared Drupal 11.4.13 and 11.4.14 installer source. The WordPress half follows CISA's and Wordfence's description; the vendor names no path. |
| `locateandfilter-preview` | Wordfence's CVE record and the LocateAndFilter 1.7.1 source: the direct preview script accepts submitted data. The plugin and its server were not run. |
| `liferay-direct-jsp-xss` | Portal 7.4.3.129-ga129 Marketplace `icon.jsp`, Portal 7.4.3.132-ga132 blogs caption JSP, their web contexts and JSP servlet registration; fixes 0c3ab89 and afd9e77; Tomcat 9.0.111 URL normalization. Fixed DXP 2025.Q1.5 answered 60 harmless route and parameter checks; `test/real/liferay.mjs` asked 6000 generated spellings, seeds 20261217–20261220, and found no accepted route the policy passed. CI asks it again on every push. The affected releases were not run. |
| `gpustack-real-ip` | uvicorn, the server GPUStack runs on: which spellings of a header line reach the application. GPUStack was not run. |
| `wp-rocket-beacon` | WP Rocket v3.24.1 and v3.24.2 source, WordPress 6.9 admin-ajax.php, Debian PHP 8.4.28 request parsing (`test/fixtures/wp-rocket-php-8.4.28-answers.json`), and the repository’s Apache 2.4/mod_php path cases. WP Rocket itself was not run; no fixed-release differential fuzz was possible. |
| `php2shell`, `php-object-injection` | PHP 8.3 under Apache 2.4: which multipart spellings its parser accepts, and which strings `unserialize()` builds an object from, by which transport. |
| every policy | A recorded admin session on a real WordPress 7.1.5 (login, settings, a post written and edited, an upload, a comment): 25 requests, none reset by any policy. |
| `node2shell` | Express 5 and Koa on Node 24: which `Content-Encoding` spellings reach the Brotli decoder. Only valid Brotli was sent, to a patched Node. |
| `react2shell` | Next.js 16.0.6 with React 19.2.0: which bodies, headers, part charsets, JSON escapes and transfer codings reach the reference walk, by a reference that throws while walking. No exploit was sent. |
| `ruby2shell` | Rack 3.2.9 and 2.2.21 on Ruby 3.3.8: which spellings of a multipart field's `charset` Rack tags it with, read back from a harmless field. No overflow was triggered; Rails was not run. |
| `log4shell` | Log4j 2.14.1: which of 25 lookup spellings made the logger connect out. All 17 that did are reset. |
| `java4shell` | The shape shirudo's `java-base64` guard refuses inside the JVM, and OpenJDK 17: its decoder refuses every form of it, and no encoder output of 1 to 5,000 bytes has it. Not run on an affected x86-64 JVM. |
| `aspnet-anticsrf` | Mandiant's description of how the module writes its token, and real .NET Framework on a Windows runner in CI (`test/dotnet/TokenLayout.cs`): what that token looks like, that no other type looks like it, and that what follows a string is not read. The module itself was not run. |
| `spiral-session` | Spiral 3.17.0 and 3.17.1 source for the `sid` cookie, validator and file handler; PHP 8.4.28's cookie parser on localhost for harmless spellings; RoadRunner's cookie mapping source. A complete Spiral server was not run because Packagist was unreachable. |
| `monai-label`, `litellm-guardrails` | FastAPI on uvicorn, the stack both run on: how paths are routed and queries decoded. Neither product was run. |
| `circleci-mcp-remote` | The 0.19.1 request handler and 0.19.2 fix source, and the fixed 0.19.2 npm package on localhost: which `/mcp` spellings reach its route. Differential fuzz: 4000 harmless requests, seed 20261214, 25 routed and all 25 reset. No affected build was run. |
| `struts-method-prefix` | Struts 2.3.28 on Jetty, an affected build with Dynamic Method Invocation on: which spellings of the `method:` prefix it reads, from a query, a form body and a multipart field. Asked with ordinary method names; no exploit was sent. |
| `plex-timeline-protocol` | Plex Media Server 1.43.5, the fixed build, with a player registered: which spellings of the `protocol` parameter it reads, by the refusals in its log. No recorded session of a real Plex client was replayed. |
| `proftpd-mod-copy` | ProFTPD 1.3.8 with mod_copy: which spellings of the two commands it recognises, the Telnet control bytes it strips out of a command among them. 1.3.5 was not run. |
| `onlyoffice-encrypted-upload` | The source of ONLYOFFICE server 5.6.3.1 and of its fix: how the marker is compared and where the extension ends. No Document Server was run. |
| `ahsaycbs-update-receivers` | Nothing but the advisories, which name the path, and Tomcat 9.0 for its spellings. AhsayCBS is commercial and was not run. |
| `geoserver-stored-query` | The source of GeoServer 2.27.6: how parameter names are matched, where form and multipart fields join the query string, how the service is chosen from what follows the first slash, and which encodings an XML body is read in. No GeoServer was run. |
| `geoserver-wps-execute` | GeoServer 2.28.5 and fix 4cac11f1 source; fixed GeoServer 2.28.6.1 image with the WPS extension, asked with harmless incomplete operations and 6000 generated spellings. The policy resets every accepted generated spelling. No affected version or exploit was run. |
| `grafana-secrets` | Grafana 13.3.1 itself: which `Cookie` header spellings Go's `Request.Cookie` reads a named cookie from, and which spellings of the receiver test route reach its handler. Percent-encoding anywhere in the route does; `//`, `/./` and a trailing slash do not. |
| `vite-virtual-modules` | Vite 6.4.5, 7.3.7 and 8.3.6 request and resolver source, plus the escaping fix in e5f23b6; harmless requests to fixed Vite 6.4.6, 7.3.8 and 8.3.7 on localhost, including each ID, encoded bytes, a 300-byte base path and nearby refused paths. Vite 8's Rolldown binary fix and affected releases were not run. |
| `unrealircd-label` | The IRC tag parser and labeled-response module at the last affected commit 59546a2 and fix 05b5f5f: a forbidden decoded delimiter needs a backslash on the wire. Interpreter cases use benign unknown escapes only. The fixed server was not run: its download host did not resolve here, and this machine has neither a C compiler nor make. |
| `nfsd-session-cache` | The kernel's own NFS client and server, Linux 6.10 and the runner's kernel in CI: two real mounts, vers=4.1 and 4.2, recorded on their way to nfsd. The client's CREATE_SESSION asks for 7584 bytes, as one fragment with an empty tag; nfsd reads a call in two fragments, a tag of 128 bytes and a credential of 800. On Linux 6.12, mounts through a loopback the policy was enforcing on: 64 MB written and read back, nothing reset but the calls sent to be. No affected kernel was attacked and no other vendor's client was run. |
| `oracle-xdb-listener` | Oracle AI Database 26ai Free 23.26.4.0.0 from the fixed Docker Hub image: harmless TNS CONNECT and GET / requests identified the case, whitespace and quoted spellings that reach XML DB HTTP and neighbours that do not. A python-oracledb SQL client completed `SELECT 1 FROM DUAL`. `test/real/oracle.mjs` asks it again in CI; 153 of 4000 generated spellings reached XML DB HTTP, and all were reset. Oracle's listener source was unavailable; no affected release or exploit was run. |
| `h2c` | nginx 1.27 and httpd 2.4.71 with cleartext HTTP/2 enabled. |
| `quic` | The QUIC Initial packet a real curl sends with `--http3-only`. That a refused client falls back to TCP was not tested. |
| `legacy-clients` | The ClientHellos twelve real client stacks send: openssl 3.6, curl on macOS, Alpine and CentOS 7, BusyBox wget, Go, Java 17, node, python. Only macOS's curl offers a weak suite. |

No policy has been run against an exploit on a vulnerable build. What is
shown is that each resets the request shapes the software accepts and the
advisory describes.

## What is not covered yet

`node tools/kev.mjs` compares the `@cve` lines here with CISA's Known Exploited
Vulnerabilities catalogue and lists the recent entries no policy covers. An
entry is a candidate when the software can be run and its advisory names a
request, a path or a header; many name nothing.

## More

- [Writing a policy](docs/writing.md): the layout, the opening comments, and
  what the first drafts here got wrong.
- [Testing a policy](docs/testing.md): the two test scripts, the cases files,
  and where cases come from.
