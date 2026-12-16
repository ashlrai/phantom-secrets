// Fork pull requests get a read-only GITHUB_TOKEN and may not be allowed to
// write the Actions cache. A denied cache write must not fail CI Gate.
// The checks themselves still run; only the save is optional.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const CI = readFileSync(
    join(dirname(fileURLToPath(import.meta.url)), "..", "..", ".github", "workflows", "ci.yml"),
    "utf8",
);

function stepBlock(name) {
    const at = CI.indexOf(`- name: ${name}\n`);
    assert.notEqual(at, -1, `step ${name} missing`);
    const next = CI.indexOf("\n      - ", at + 1);
    return CI.slice(at, next === -1 ? at + 800 : next);
}

test("verified tool caches are not saved on pull_request and a denied write does not fail the job", () => {
    for (const name of ["Save verified cargo-deny archive", "Save verified gitleaks archive"]) {
        const block = stepBlock(name);
        assert.match(block, /github\.event_name != 'pull_request'/, name);
        assert.match(block, /continue-on-error: true/, name);
        assert.match(block, /uses: actions\/cache\/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9/, name);
    }
});

test("Lint does not save the Rust cache on a pull request", () => {
    const lint = CI.slice(CI.indexOf("\n  lint:\n"), CI.indexOf("\n  dependency-policy:\n"));
    assert.match(lint, /Swatinem\/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0/);
    assert.match(lint, /save-if: \$\{\{ github\.event_name != 'pull_request' \}\}/);
});

test("affected Rust tests restore the uninstrumented Linux cache written on main", () => {
    const nightly = CI.slice(CI.indexOf("\n  test:\n"), CI.indexOf("\n  affected-tests:\n"));
    const affected = CI.slice(CI.indexOf("\n  affected-tests:\n"), CI.indexOf("\n  coverage:\n"));
    const action = /uses: Swatinem\/rust-cache@([a-f0-9]{40})/;
    assert.ok(nightly.match(action));
    assert.equal(affected.match(action)?.[1], nightly.match(action)[1]);
    assert.match(nightly, /shared-key: \$\{\{ runner\.os == 'Linux' && 'workspace-tests' \|\| '' \}\}/);
    assert.match(nightly, /save-if: \$\{\{ runner\.os != 'Linux' \|\| github\.ref == 'refs\/heads\/main' \}\}/);
    assert.match(nightly, /cache-on-failure: \$\{\{ runner\.os == 'Linux' \}\}/);
    assert.match(nightly, /cache-bin: \$\{\{ runner\.os != 'Linux' \}\}/);
    assert.match(nightly, /cargo build --workspace --all-targets --locked/);
    assert.match(nightly, /CARGO_TARGET_DIR: \$\{\{ runner\.temp \}\}\/phantom-coverage/);
    assert.match(affected, /shared-key: workspace-tests\n\s+save-if: "false"\n\s+cache-bin: "false"/);
});

test("classification leaves affected-test filterset resolution to the affected job", () => {
    const changes = CI.slice(CI.indexOf("\n  changes:\n"), CI.indexOf("\n  test:\n"));
    assert.doesNotMatch(changes, /filterset|cargo metadata/);
    const affected = CI.slice(CI.indexOf("\n  affected-tests:\n"), CI.indexOf("\n  coverage:\n"));
    assert.match(affected, /bash scripts\/ci\/affected-filterset\.sh/);
});

test("CI Gate still reports on every pull request and merge_group", () => {
    assert.match(CI, /\n  merge_group:\n/);
    assert.doesNotMatch(CI, /pull_request:[\s\S]{0,200}paths:/);
    assert.match(CI, /\n  gate:\n    name: CI Gate\n    if: always\(\)/);
    assert.equal(CI.includes("secrets."), false);
});
