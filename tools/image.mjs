#!/usr/bin/env node
/* Run a vendor's container image where there is no Docker: an image is a
 * list of tarballs, and a registry hands them out over HTTPS.
 *
 *   node tools/image.mjs pull docker.osgeo.org/geoserver:2.28.6.1 /workspace/geoserver
 *   node tools/image.mjs graft /workspace/geoserver
 *   sh /workspace/geoserver/.start.sh
 *
 * `pull` fetches the image for linux/amd64, checks each layer against its
 * digest, and unpacks the layers in order into the directory. It writes
 * what the image says about itself to .image.json there: its command, its
 * environment, the directory it starts in and its ports.
 *
 * `graft` is for a machine that may not chroot. It links into this
 * machine's own tree every path the image has and this machine lacks, so
 * that the image's programs find their files where they expect them:
 * /opt/java, /usr/local/tomcat, a library this machine does not have. A
 * path this machine has already is left alone, so the machine's own
 * programs go on working. It writes .start.sh, which starts the server as
 * the image would, and .grafted, the links it made. It needs a machine
 * whose own tree may be written, as a sandbox's is: never run it on a
 * machine you mean to keep.
 *
 * Give `pull` a directory with room: an image is often a gigabyte.
 */
import { createHash } from "node:crypto";
import { createWriteStream, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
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

// What the machine keeps for itself: nothing of the image goes over these.
const OWN = new Set(["proc", "sys", "dev", "tmp", "run", "workspace", "home", "root", "mnt", "media", "boot"]);

function graft(dir) {
  const about = JSON.parse(readFileSync(join(dir, ".image.json"), "utf8"));
  const made = [];
  const walk = (rel) => {
    let names = [];
    // A directory of the image's that may not be read holds nothing to link.
    try { names = readdirSync(join(dir, rel)); } catch {}
    for (const name of names) {
      if (rel === "" && (OWN.has(name) || name.startsWith(".image") || name === ".start.sh" || name === ".grafted")) continue;
      const theirs = join(dir, rel, name), ours = join("/", rel, name);
      let here = null;
      try { here = lstatSync(ours); } catch {}
      if (!here) { symlinkSync(theirs, ours); made.push(ours); continue; }
      // Both have it. Go in only where both are real directories: a file
      // of this machine's stays, and so does a link of either's.
      let into = false;
      try { into = !lstatSync(theirs).isSymbolicLink() && lstatSync(theirs).isDirectory() && statSync(ours).isDirectory(); } catch {}
      if (into) walk(join(rel, name));
    }
  };
  walk("");
  writeFileSync(join(dir, ".grafted"), made.join("\n") + "\n");

  const quote = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
  const command = [...about.entrypoint, ...about.cmd];
  if (!command.length) fail(`${about.image} names no command: start it by hand`);
  const lines = ["#!/bin/sh", `# ${about.image} (${about.digest}), as the image starts itself.`, ...about.env.map((e) => `export ${e.slice(0, e.indexOf("="))}=${quote(e.slice(e.indexOf("=") + 1))}`), `cd ${quote(about.workdir)}`, `exec ${command.map(quote).join(" ")}`];
  writeFileSync(join(dir, ".start.sh"), lines.join("\n") + "\n", { mode: 0o755 });
  console.log(`${made.length} paths of ${about.image} linked into this machine; they are listed in ${join(dir, ".grafted")}\nstart it with: sh ${join(dir, ".start.sh")}\n  ports    ${about.ports.join(" ") || "none named"}`);
  if (about.user !== "root" && about.user !== "0") console.log(`  the image runs as ${about.user}; here it runs as you`);
}

const [verb, a, b] = process.argv.slice(2);
if (verb === "pull" && a && b) await pull(a, b);
else if (verb === "graft" && a) graft(a);
else { console.error("usage: node tools/image.mjs pull <image> <directory>\n       node tools/image.mjs graft <directory>"); process.exit(2); }
