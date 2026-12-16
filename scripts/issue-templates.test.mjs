import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

// Issue forms are read by first-time contributors. A dropdown option that
// names a release (for example "Current 0.7.7 source") goes stale on the next
// release, so options stay version-free and ask the reporter for the exact
// version or commit SHA instead.
const dir = resolve(dirname(fileURLToPath(import.meta.url)), "../.github/ISSUE_TEMPLATE");
const forms = readdirSync(dir).filter((f) => f.endsWith(".yml") && f !== "config.yml");
const pinnedVersion = /\bv?\d+\.\d+\.\d+\b/;

test("issue forms exist", () => {
  for (const f of ["bug_report.yml", "documentation.yml", "feature_request.yml"]) {
    assert.ok(forms.includes(f), `missing .github/ISSUE_TEMPLATE/${f}`);
  }
});

test("issue form dropdown options do not pin a release version", () => {
  for (const f of forms) {
    const lines = readFileSync(join(dir, f), "utf8").split("\n");
    let inOptions = false;
    for (const [i, line] of lines.entries()) {
      if (/^\s+options:\s*$/.test(line)) { inOptions = true; continue; }
      if (inOptions && !/^\s+- /.test(line)) inOptions = false;
      if (inOptions) {
        assert.doesNotMatch(line, pinnedVersion, `${f}:${i + 1} pins a version in a dropdown option`);
      }
    }
  }
});

// The issue chooser and the documentation form both point a first-time
// contributor at the fork-to-merge path in CONTRIBUTING.md, and that anchor
// must still exist.
const contributorPath = "CONTRIBUTING.md#contribute-with-an-agent";

test("issue chooser and documentation form link the contributor path", () => {
  for (const f of ["config.yml", "documentation.yml"]) {
    const text = readFileSync(join(dir, f), "utf8");
    assert.ok(text.includes(contributorPath), `${f} does not link ${contributorPath}`);
  }
  const contributing = readFileSync(resolve(dir, "../../CONTRIBUTING.md"), "utf8");
  assert.match(contributing, /^### Contribute with an agent$/m);
});

test("documentation form asks for the exact version or commit SHA", () => {
  const doc = readFileSync(join(dir, "documentation.yml"), "utf8");
  assert.match(doc, /exact release version or commit SHA/);
});

test("every issue form places confirmation checkboxes last", () => {
  for (const f of forms) {
    const ids = [...readFileSync(join(dir, f), "utf8").matchAll(/^\s+id:\s+(\S+)\s*$/gm)]
      .map((match) => match[1]);
    assert.ok(ids.length > 0, `${f} has no form fields`);
    assert.equal(ids.at(-1), "terms", `${f} should end with confirmation checkboxes (id: terms)`);
  }
});

test("feature request editor integration option lists every setup client", () => {
  const setup = readFileSync(resolve(dir, "../../crates/phantom-cli/src/commands/setup.rs"), "utf8");
  const body = setup.split("pub enum Client {")[1]?.split("\n}")[0];
  assert.ok(body, "setup Client enum missing");
  const clients = [...body.matchAll(/(?:#\[value\(name = "([a-z-]+)"[^\n]*\)\]\s*)?^    ([A-Z][A-Za-z]+),/gm)]
    .map((match) => match[1] ?? match[2].toLowerCase());
  const feature = readFileSync(join(dir, "feature_request.yml"), "utf8");
  const editorLine = feature.split("\n").find((line) => line.includes("Editor integration ("));
  assert.ok(editorLine, "feature_request.yml is missing the Editor integration option");
  for (const client of clients) {
    assert.match(editorLine, new RegExp(`\\b${client}\\b`, "i"), `feature_request.yml omits setup client ${client}`);
  }
});

test("bug report source identity is optional because its label says if applicable", () => {
  const bug = readFileSync(join(dir, "bug_report.yml"), "utf8");
  const block = bug.split("id: source_identity")[1]?.split("\n  - type:")[0];
  assert.ok(block, "bug_report.yml is missing source_identity field");
  assert.match(block, /required:\s*false\b/);
});

test("every issue form defines metadata and unique field ids", () => {
  for (const f of forms) {
    const text = readFileSync(join(dir, f), "utf8");
    for (const key of ["name:", "description:", "labels:", "body:"]) {
      assert.match(text, new RegExp(`^${key}`, "m"), `${f} is missing top-level ${key}`);
    }
    const ids = [...text.matchAll(/^\s+id:\s+(\S+)\s*$/gm)].map((match) => match[1]);
    assert.equal(new Set(ids).size, ids.length, `${f} has duplicate field ids`);
  }
});

test("pull request template covers change scope, trust boundary, verification, and checklist", () => {
  const template = readFileSync(resolve(dir, "../PULL_REQUEST_TEMPLATE.md"), "utf8");
  for (const heading of [
    "## What this changes",
    "## Change and trust boundary",
    "## How to verify",
    "## Checklist",
    "## Agent used",
  ]) {
    assert.ok(template.includes(heading), `PULL_REQUEST_TEMPLATE.md is missing ${heading}`);
  }
});
