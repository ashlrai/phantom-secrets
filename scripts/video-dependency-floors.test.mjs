import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

// Every install recorded in video/package-lock.json must be at or above the
// patched release of its major line. video/package.json holds these floors with
// npm overrides because Remotion pins semver and ws to exact versions, which
// leaves Dependabot unable to update them on its own.
const FLOORS = [
  { name: "semver", floors: ["6.3.2", "7.8.6"], advisory: "GHSA-rfgr-cjwv-66j6" },
  { name: "ws", floors: ["8.23.0"], advisory: "GHSA-37g9-w4hg-h9qr" },
  { name: "zod", floors: ["4.6.6"], advisory: "GHSA-mrhx-c7xc-m3w5" },
];
const root = dirname(dirname(fileURLToPath(import.meta.url)));
const lockPath = join(root, "video", "package-lock.json");

export function compareVersions(a, b) {
  const parse = v => {
    const dash = v.indexOf("-");
    const core = dash === -1 ? v : v.slice(0, dash);
    return { nums: core.split(".").map(n => Number(n) || 0), pre: dash === -1 ? [] : v.slice(dash + 1).split(".") };
  };
  const pa = parse(a);
  const pb = parse(b);
  for (let i = 0; i < Math.max(pa.nums.length, pb.nums.length); i++) {
    const d = (pa.nums[i] ?? 0) - (pb.nums[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  if (pa.pre.length === 0 || pb.pre.length === 0) return pa.pre.length === pb.pre.length ? 0 : pa.pre.length === 0 ? 1 : -1;
  for (let i = 0; i < Math.max(pa.pre.length, pb.pre.length); i++) {
    const xa = pa.pre[i];
    const xb = pb.pre[i];
    if (xa === undefined) return -1;
    if (xb === undefined) return 1;
    if (xa === xb) continue;
    const aNum = /^\d+$/.test(xa);
    const bNum = /^\d+$/.test(xb);
    if (aNum && bNum) return Number(xa) < Number(xb) ? -1 : 1;
    if (aNum !== bNum) return aNum ? -1 : 1;
    return xa < xb ? -1 : 1;
  }
  return 0;
}

// A version passes when it meets the floor of its own major, or is from a major
// newer than every listed floor.
export function meetsFloor(version, floors) {
  const major = v => Number(v.split(".")[0]);
  const floor = floors.find(f => major(f) === major(version));
  if (floor) return compareVersions(version, floor) >= 0;
  return floors.every(f => major(version) > major(f));
}

export function installsOf(lock, pkg) {
  const installs = [];
  for (const [path, entry] of Object.entries(lock.packages ?? {})) {
    if (path === `node_modules/${pkg}` || path.endsWith(`/node_modules/${pkg}`)) {
      installs.push({ path, version: entry.version });
    }
  }
  const walk = (deps, trail) => {
    for (const [name, entry] of Object.entries(deps ?? {})) {
      const at = trail ? `${trail}>${name}` : name;
      if (name === pkg && entry.version) installs.push({ path: `dependencies:${at}`, version: entry.version });
      walk(entry.dependencies, at);
    }
  };
  walk(lock.dependencies, "");
  return installs;
}

test("compareVersions orders release and prerelease triples", () => {
  assert.equal(compareVersions("4.6.6", "4.6.6"), 0);
  assert.equal(compareVersions("4.6.5", "4.6.6"), -1);
  assert.equal(compareVersions("4.6.7", "4.6.6"), 1);
  assert.equal(compareVersions("3.25.76", "4.6.6"), -1);
  assert.equal(compareVersions("4.10.0", "4.6.6"), 1);
  assert.equal(compareVersions("5.0.0", "4.6.6"), 1);
  assert.equal(compareVersions("4.6.6-canary.1", "4.6.6"), -1);
});

test("meetsFloor checks each major line against its own floor", () => {
  const floors = ["6.3.2", "7.8.6"];
  assert.equal(meetsFloor("6.3.2", floors), true);
  assert.equal(meetsFloor("6.3.1", floors), false);
  assert.equal(meetsFloor("7.5.3", floors), false);
  assert.equal(meetsFloor("7.8.6", floors), true);
  assert.equal(meetsFloor("8.0.0", floors), true);
  assert.equal(meetsFloor("5.7.2", floors), false);
});

test("installsOf finds top-level and nested lockfile entries", () => {
  const installs = installsOf({
    packages: {
      "": {},
      "node_modules/zod": { version: "4.6.7" },
      "node_modules/a/node_modules/zod": { version: "3.25.76" },
      "node_modules/zod-not": { version: "9.9.9" },
    },
    dependencies: { zod: { version: "4.6.7", dependencies: { zod: { version: "4.0.0" } } } },
  }, "zod");
  assert.deepEqual(
    installs.map(i => `${i.path}@${i.version}`).sort(),
    [
      "dependencies:zod@4.6.7",
      "dependencies:zod>zod@4.0.0",
      "node_modules/a/node_modules/zod@3.25.76",
      "node_modules/zod@4.6.7",
    ].sort(),
  );
});

for (const { name, floors, advisory } of FLOORS) {
  test(`every ${name} in video/package-lock.json is patched (${floors.join(", ")})`, () => {
    const lock = JSON.parse(readFileSync(lockPath, "utf8"));
    const installs = installsOf(lock, name);
    assert.ok(installs.length > 0, `no ${name} package entries found in video/package-lock.json`);
    const vulnerable = installs.filter(i => !meetsFloor(i.version, floors));
    assert.deepEqual(vulnerable, [],
      `vulnerable ${name} (${advisory}): ${vulnerable.map(i => `${i.path}@${i.version}`).join(", ")}`);
  });
}
