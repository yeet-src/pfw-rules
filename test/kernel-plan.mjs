/* Which policies the kernel test has to run for a change, split among runners.
 *
 *   node test/kernel-plan.mjs [--shards N]              every policy
 *   git diff --name-only A B | node test/kernel-plan.mjs --changed [--shards N]
 *
 * Prints JSON for a workflow's matrix: [{ "shard": "1/3", "policies": "a.pfc
 * b.pfc" }, ...], and [] when the change touches nothing the kernel test
 * reads. Each `policies` is what one runner hands test/kernel-ns.sh.
 *
 * The kernel test is slow because the firewall is loaded once for each policy
 * and each setting of its knobs, some 17 seconds a time, one after another.
 * So a pull request runs only the policies it changes, and a run of them all
 * is shared out. Nothing here names a policy or keeps a list: what there is
 * to run, and how long each takes, is read from `test/kernel.mjs --list`.
 *
 * With --changed the names of the changed files come on standard input. A
 * policy or its cases file selects that policy. Documents, and the tests the
 * kernel test does not read, select nothing. Any other file (the kernel test
 * itself, a fixture, the workflow, a file this does not know) selects every
 * policy: a wrong guess here must cost time, never a test.
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const args = process.argv.slice(2);
const at = args.indexOf("--shards");
const MOST = at < 0 ? 4 : Number(args[at + 1]);
if (!Number.isInteger(MOST) || MOST < 1) { console.error("kernel-plan: --shards takes a whole number, 1 or more"); process.exit(2); }

/* Seconds, near enough: a load of the firewall, and one case's connection
 * with its waits. A runner also spends about a minute getting ready, so a
 * shard is not worth starting for less than a few minutes of this. */
const LOAD = 17, CASE = 1, WORTH = 150;

/* --list prints a line "<policy> on :<port>" for each load and one line for
 * each case under it, and loads nothing. PFW_CORE is not read by it. */
const list = spawnSync(process.execPath, [fileURLToPath(new URL("kernel.mjs", import.meta.url)), "--list"], { encoding: "utf8", maxBuffer: 64 << 20 });
if (list.status !== 0) { console.error(`kernel-plan: test/kernel.mjs --list failed:\n${list.stderr}`); process.exit(1); }
const cost = new Map();
let now = null;
for (const line of list.stdout.split("\n")) {
  const load = line.match(/^(\S+\.pfc) on :\d+/);
  if (load) { now = load[1]; cost.set(now, (cost.get(now) ?? 0) + LOAD); }
  else if (now && /^ {2}- /.test(line)) cost.set(now, cost.get(now) + CASE);
}
if (!cost.size) { console.error("kernel-plan: test/kernel.mjs --list named no policy"); process.exit(1); }

let chosen = [...cost.keys()];
if (args.includes("--changed")) {
  const named = new Set();
  let all = false;
  for (const file of readFileSync(0, "utf8").split("\n").map((l) => l.trim()).filter(Boolean)) {
    const policy = file.match(/^test\/cases\/(.+)\.mjs$/) ?? file.match(/^((?!test\/|tools\/|docs\/)[^/]+\/[^/]+)\.pfc$/);
    if (policy) named.add(policy[1] + ".pfc");
    else if (!/\.md$|^docs\/|^tools\/|^test\/(real|dotnet)\/|^test\/(run|e2e)\.mjs$/.test(file)) all = true;
  }
  /* A policy that was deleted, or has no kernel cases, is not in `cost`. */
  if (!all) chosen = chosen.filter((p) => named.has(p));
}

/* The longest first, each to the shard with the least so far. */
const total = chosen.reduce((sum, p) => sum + cost.get(p), 0);
const n = Math.min(MOST, chosen.length, Math.max(1, Math.round(total / WORTH)));
const shards = Array.from({ length: n }, () => ({ cost: 0, policies: [] }));
for (const p of chosen.sort((a, b) => cost.get(b) - cost.get(a) || a.localeCompare(b))) {
  const least = shards.reduce((a, b) => (b.cost < a.cost ? b : a));
  least.cost += cost.get(p);
  least.policies.push(p);
}
console.log(JSON.stringify(shards.map((s, i) => ({ shard: `${i + 1}/${n}`, policies: s.policies.sort().join(" ") }))));
