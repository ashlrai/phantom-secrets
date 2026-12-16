import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel) => readFileSync(join(root, rel), "utf8");

const FORBIDDEN_TRACKED = [
  { pattern: /^\.bridge-evidence\//, reason: "internal fleet evidence must not be committed" },
  { pattern: /^(?:RESULT|BRIDGE_NOTES|notes|task_plan)\.md$/, reason: "root scratch/evidence notes must not be committed" },
  { pattern: /^RQ-[^/]+\.patch$/, reason: "unapplied fleet patches must not be committed" },
  { pattern: /^pr-clear-[^/]+\.tsv$/, reason: "fleet queue scratch files must not be committed" },
  { pattern: /(?:^|\/)\.DS_Store$/, reason: "macOS Finder metadata must not be committed" },
  { pattern: /(?:^|\/)(?:target|node_modules|\.next|dist|__pycache__|\.venv)\//, reason: "build/dependency outputs must not be committed" },
];

function findForbiddenPaths(paths) {
  const hits = [];
  for (const p of paths) {
    for (const rule of FORBIDDEN_TRACKED) {
      if (rule.pattern.test(p)) {
        hits.push(`${p}: ${rule.reason}`);
        break;
      }
    }
  }
  return hits;
}

function liveTrackedPaths() {
  const cached = execFileSync("git", ["ls-files", "-z"], { cwd: root, encoding: "utf8" })
    .split("\0")
    .filter(Boolean);
  const deleted = new Set(
    execFileSync("git", ["diff", "--name-only", "--diff-filter=D", "-z"], { cwd: root, encoding: "utf8" })
      .split("\0")
      .filter(Boolean),
  );
  return cached.filter((p) => !deleted.has(p));
}

test("root and npm MIT LICENSE files match byte-for-byte", () => {
  const rootLicense = readFileSync(join(root, "LICENSE"));
  assert.match(rootLicense.toString("utf8"), /^MIT License\b/);
  for (const copy of ["npm/LICENSE", "npm-mcp/LICENSE"]) {
    assert.deepEqual(readFileSync(join(root, copy)), rootLicense, `${copy} drifted from root LICENSE`);
  }
});

test("workspace crates, npm packages, and citation metadata consistently declare MIT", () => {
  const workspaceCargo = read("Cargo.toml");
  assert.match(workspaceCargo, /\[workspace\.package\][\s\S]*?^license\s*=\s*"MIT"\s*$/m);

  const crateDirs = readdirSync(join(root, "crates"), { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();
  assert.ok(crateDirs.length > 0, "no workspace crates found");
  for (const crateDir of crateDirs) {
    const manifest = read(`crates/${crateDir}/Cargo.toml`);
    assert.match(
      manifest,
      /^(?:license\.workspace\s*=\s*true|license\s*=\s*"MIT")\s*$/m,
      `crates/${crateDir}/Cargo.toml must declare MIT or inherit workspace license`,
    );
  }

  for (const pkgPath of ["npm/package.json", "npm-mcp/package.json"]) {
    assert.equal(JSON.parse(read(pkgPath)).license, "MIT", `${pkgPath} must declare MIT`);
  }

  assert.match(read("CITATION.cff"), /^license:\s*MIT\s*$/m);
});

test("no stale root notes, fleet evidence, or build outputs are tracked", () => {
  assert.deepEqual(findForbiddenPaths(liveTrackedPaths()), []);
});

test("forbidden-path guard catches stale notes and build outputs while allowing valid paths", () => {
  const sampleBad = [
    ".bridge-evidence/RQ-DRAIN2-PS-00-triage.md",
    "RESULT.md",
    "BRIDGE_NOTES.md",
    "notes.md",
    "task_plan.md",
    "RQ-123.patch",
    "pr-clear-1.tsv",
    "docs/.DS_Store",
    "target/debug/phantom",
    "apps/web/.next/build-manifest.json",
    "examples/temporal-codec-python/.venv/bin/python",
    "examples/temporal-codec-python/__pycache__/codec.pyc",
    "npm/node_modules/foo/index.js",
  ];
  assert.equal(findForbiddenPaths(sampleBad).length, sampleBad.length);

  const sampleGood = [
    "LICENSE",
    "CONTRIBUTING.md",
    "GEMINI.md",
    "docs/internal/notes.md",
    "apps/web/src/app/api/v1/billing/checkout/route.ts",
    "scripts/repo-hygiene-and-license.test.mjs",
  ];
  assert.deepEqual(findForbiddenPaths(sampleGood), []);
});
