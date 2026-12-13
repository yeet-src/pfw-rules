#!/usr/bin/env node
/* Run a vendor's container image where there is no Docker: an image is a
 * list of tarballs, and a registry hands them out over HTTPS.
 *
 *   node tools/image.mjs pull docker.osgeo.org/geoserver:2.28.6.1 /workspace/geoserver
 *   node tools/image.mjs enter /workspace/geoserver
 *   sh /workspace/geoserver/.start.sh
 *
 * `pull` fetches the image for linux/amd64, checks each layer against its
 * digest, and unpacks the layers in order into the directory. It writes
 * what the image says about itself to .image.json there: its command, its
 * environment, the directory it starts in and its ports.
 *
 * `enter` writes .start.sh, which starts the server as the image would,
 * with the directory as its /. It needs no root and no Docker: a user
 * namespace (`unshare -r -m`) makes the caller root over the unpacked
 * files alone, and `chroot` is then allowed. Nothing outside the directory
 * is written. A variable set before .start.sh replaces the image's own.
 *
 * The namespace holds one user, its root. A server that hands its files
 * to another user or becomes one as it starts (nginx to `nginx`, postgres
 * to `postgres`) fails there with "Invalid argument": start it with the
 * image's own switch for staying root where it has one, or run its
 * program directly and not through its entrypoint.
 *
 * Give `pull` a directory with room: an image is often a gigabyte.
 */
import { createHash } from "node:crypto";
import { createWriteStream, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { join } from "node:path";

const ACCEPT = [
  "application/vnd.oci.image.index.v1+json",
  "application/vnd.docker.distribution.manifest.list.v2+json",
  "application/vnd.oci.image.manifest.v1+json",
  "application/vnd.docker.distribution.manifest.v2+json",
].join(", ");

const fail = (why) => { console.error(`image: ${why}`); process.exit(1); };

// docker.osgeo.org/geoserver:2.28.6.1, ghcr.io/org/name@sha256:..., or a
// Docker Hub name as docker writes it: vulhub/struts2:2.3.28, debian:12.
function parse(image) {
  let rest = image, registry = "registry-1.docker.io";
  const first = image.split("/")[0];
  if (image.includes("/") && (first.includes(".") || first.includes(":") || first === "localhost")) {
    registry = first; rest = image.slice(first.length + 1);
  }
  if (registry === "docker.io") registry = "registry-1.docker.io";
  let ref = "latest";
  const at = rest.indexOf("@");
  if (at >= 0) { ref = rest.slice(at + 1); rest = rest.slice(0, at); }
  else if (rest.lastIndexOf(":") > rest.lastIndexOf("/")) { ref = rest.slice(rest.lastIndexOf(":") + 1); rest = rest.slice(0, rest.lastIndexOf(":")); }
  if (registry === "registry-1.docker.io" && !rest.includes("/")) rest = `library/${rest}`;
  return { registry, repo: rest, ref };
}

// A registry answers 401 with where its tokens come from. One that asks
// for none is used without.
async function token({ registry, repo }) {
  const probe = await fetch(`https://${registry}/v2/`);
  if (probe.status !== 401) return null;
  const ask = probe.headers.get("www-authenticate") ?? "";
  const field = (name) => ask.match(new RegExp(`${name}="([^"]*)"`))?.[1];
  const realm = field("realm");
  if (!realm) fail(`${registry} wants a sign-in this cannot do: ${ask}`);
  const url = new URL(realm);
  if (field("service")) url.searchParams.set("service", field("service"));
  url.searchParams.set("scope", `repository:${repo}:pull`);
  const res = await fetch(url);
  if (!res.ok) fail(`no pull token for ${repo} from ${url.host}: HTTP ${res.status}`);
  const body = await res.json();
  return body.token ?? body.access_token;
}

async function pull(image, dir) {
  const at = parse(image);
  const tok = await token(at);
  const auth = tok ? { Authorization: `Bearer ${tok}` } : {};
  const get = (path, headers = {}) => fetch(`https://${at.registry}/v2/${at.repo}/${path}`, { headers: { ...auth, ...headers } });

  let res = await get(`manifests/${at.ref}`, { Accept: ACCEPT });
  if (!res.ok) fail(`no manifest for ${image}: HTTP ${res.status}`);
  let digest = res.headers.get("docker-content-digest");
  let manifest = await res.json();
  if (manifest.manifests) {
    const mine = manifest.manifests.find((m) => m.platform?.os === "linux" && m.platform?.architecture === "amd64");
    if (!mine) fail(`${image} has no linux/amd64 image`);
    digest = mine.digest;
    res = await get(`manifests/${digest}`, { Accept: ACCEPT });
    if (!res.ok) fail(`no linux/amd64 manifest for ${image}: HTTP ${res.status}`);
    manifest = await res.json();
  }
  res = await get(`blobs/${manifest.config.digest}`);
  if (!res.ok) fail(`no config for ${image}: HTTP ${res.status}`);
  const config = await res.json();

  mkdirSync(dir, { recursive: true });
  const size = manifest.layers.reduce((n, l) => n + (l.size ?? 0), 0);
  console.log(`${image}: ${manifest.layers.length} layers, ${(size / 1e6).toFixed(0)} MB to fetch`);
  const blob = join(dir, ".layer");
  for (const [i, layer] of manifest.layers.entries()) {
    res = await get(`blobs/${layer.digest}`);
    if (!res.ok) fail(`layer ${i + 1}: HTTP ${res.status}`);
    const hash = createHash("sha256");
    await pipeline(Readable.fromWeb(res.body), async function* (source) { for await (const chunk of source) { hash.update(chunk); yield chunk; } }, createWriteStream(blob));
    if (`sha256:${hash.digest("hex")}` !== layer.digest) fail(`layer ${i + 1} is not ${layer.digest}`);

    // A layer takes a file of an earlier one away with a file named
    // .wh.<name> beside it, and the whole of a directory with .wh..wh..opq.
    const names = spawnSync("tar", ["-tf", blob], { encoding: "utf8", maxBuffer: 1 << 28 });
    if (names.status !== 0) fail(`layer ${i + 1} is not a tarball tar can read: ${names.stderr.trim().split("\n")[0]}`);
    for (const name of names.stdout.split("\n")) {
      const base = name.slice(name.lastIndexOf("/") + 1);
      if (!base.startsWith(".wh.")) continue;
      const parent = join(dir, name.slice(0, name.length - base.length));
      if (base === ".wh..wh..opq") { if (existsSync(parent)) for (const f of readdirSync(parent)) rmSync(join(parent, f), { recursive: true, force: true }); }
      else rmSync(join(parent, base.slice(4)), { recursive: true, force: true });
    }
    // Not as the image's users, and no devices: a sandbox may make neither.
    const out = spawnSync("tar", ["-xf", blob, "-C", dir, "--no-same-owner", "--delay-directory-restore", "--exclude=.wh.*", "--exclude=dev/*", "--exclude=./dev/*"], { encoding: "utf8" });
    if (out.status !== 0) fail(`layer ${i + 1} would not unpack: ${out.stderr.trim().split("\n").slice(0, 3).join("; ")}`);
    // The next layer may write into a directory this one left read-only.
    spawnSync("find", [dir, "-type", "d", "!", "-perm", "-u+w", "-exec", "chmod", "u+w", "{}", "+"]);
    console.log(`  layer ${i + 1} of ${manifest.layers.length}: ${((layer.size ?? 0) / 1e6).toFixed(0)} MB`);
  }
  rmSync(blob, { force: true });

  const c = config.config ?? {};
  const about = { image, digest, entrypoint: c.Entrypoint ?? [], cmd: c.Cmd ?? [], env: c.Env ?? [], workdir: c.WorkingDir || "/", user: c.User || "root", ports: Object.keys(c.ExposedPorts ?? {}) };
  writeFileSync(join(dir, ".image.json"), JSON.stringify(about, null, 2) + "\n");
  console.log(`unpacked in ${dir}\n  digest   ${digest}\n  command  ${[...about.entrypoint, ...about.cmd].join(" ")}\n  workdir  ${about.workdir}\n  ports    ${about.ports.join(" ") || "none named"}\n  user     ${about.user}`);
}

// The image is entered, not installed: a user namespace makes whoever runs
// this root over the unpacked files and nothing else, and in a mount
// namespace of its own the directory becomes /. The machine's /proc and
// /dev are bound in, and its resolv.conf and hosts, so that the server
// finds the network the machine has. Nothing is written outside the
// directory, and the mounts go when the server ends.
function enter(dir) {
  const about = JSON.parse(readFileSync(join(dir, ".image.json"), "utf8"));
  const quote = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
  const command = [...about.entrypoint, ...about.cmd];
  if (!command.length) fail(`${about.image} names no command: start it by hand`);
  // A variable the caller has set stays as set: `INSTALL_EXTENSIONS=true sh .start.sh`.
  const env = about.env.map((e) => { const k = e.slice(0, e.indexOf("=")); return `[ -n "\${${k}+x}" ] || ${k}=${quote(e.slice(e.indexOf("=") + 1))}; export ${k}`; });
  writeFileSync(join(dir, ".image-run.sh"), ["#!/bin/sh", `# Inside ${about.image}: its environment, its directory, its command.`, ...env, `cd ${quote(about.workdir)}`, `exec ${command.map(quote).join(" ")}`].join("\n") + "\n", { mode: 0o755 });
  const start = `#!/bin/sh
# ${about.image} (${about.digest}), as the image starts itself.
d=${quote(dir)}
exec unshare -r -m sh -c '
mkdir -p "$0/proc" "$0/dev" "$0/etc" "$0/tmp"
mount --rbind /proc "$0/proc" && mount --rbind /dev "$0/dev" || { echo "image: this machine does not let a user namespace mount" >&2; exit 1; }
for f in /etc/resolv.conf /etc/hosts; do
  [ -L "$0$f" ] && rm -f "$0$f"
  [ -e "$0$f" ] || : > "$0$f"
  mount --bind "$f" "$0$f"
done
exec chroot "$0" /bin/sh /.image-run.sh' "$d"
`;
  writeFileSync(join(dir, ".start.sh"), start, { mode: 0o755 });
  console.log(`start it with: sh ${join(dir, ".start.sh")}\n  ports    ${about.ports.join(" ") || "none named"}\n  a variable set before it replaces the image's: INSTALL_EXTENSIONS=true sh ${join(dir, ".start.sh")}`);
  console.log("  the namespace has one user, its root: a server that changes user as it starts fails with \"Invalid argument\"");
}

const [verb, a, b] = process.argv.slice(2);
if (verb === "pull" && a && b) await pull(a, b);
else if (verb === "enter" && a) enter(a);
else { console.error("usage: node tools/image.mjs pull <image> <directory>\n       node tools/image.mjs enter <directory>"); process.exit(2); }
