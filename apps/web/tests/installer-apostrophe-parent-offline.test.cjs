const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { mkdirSync, readFileSync, readdirSync, writeFileSync } = require("node:fs");
const { basename, dirname, join, resolve } = require("node:path");
const test = require("node:test");

for (const rollback of [false, true]) {
  test(`public installer preserves apostrophe paths and cleans up after ${rollback ? "rollback" : "upgrade"}`, async (t) => {
    const { createStagingFixture } = await import("../../../scripts/lib/installer-staging-fixture.mjs");
    const { root, fixture, shims, archive } = createStagingFixture(t, "phantom-public-apostrophe-");
    // Default installation derives its parent from HOME, which may contain
    // apostrophes even though the explicit install override disallows them.
    const home = join(root, "owner's home");
    const parent = join(home, ".phantom-secrets");
    const install = join(parent, "bin");
    const curlLog = join(root, "curl.jsonl");
    const tarLog = join(root, "tar.args");
    mkdirSync(install, { recursive: true });
    writeFileSync(join(install, "old-install"), "previous installation");
    const rc = join(home, ".bashrc");
    writeFileSync(rc, "# existing shell config\n");

    // Serve only the synthetic release files. Record argument boundaries so
    // split or truncated paths cannot appear to match the intended path.
    writeFileSync(join(shims, "curl"), `#!${process.execPath}
const { appendFileSync, copyFileSync } = require('node:fs');
const { join } = require('node:path');
const args = process.argv.slice(2);
if (args[0] === '--help') {
  process.stdout.write('--max-filesize\\n');
  process.exit(0);
}
appendFileSync(${JSON.stringify(curlLog)}, JSON.stringify(args) + '\\n');
const url = args.at(-1);
const base = 'https://github.com/ashlrai/phantom-secrets/releases/download/v1.2.3/';
const name = url.slice(base.length);
if (!url.startsWith(base) || !${JSON.stringify([archive, `${archive}.sha256`])}.includes(name)) process.exit(22);
const output = args.indexOf('--output');
if (output < 0) process.exit(2);
copyFileSync(join(${JSON.stringify(fixture)}, name), args[output + 1]);
process.stdout.write(url);
`, { mode: 0o755 });
    writeFileSync(join(shims, "tar"), `#!/bin/sh
if [ "$2" = '-xzf' ]; then printf '%s\\0' "$@" > "$TEST_TAR_LOG"; fi
exec /usr/bin/tar "$@"
`, { mode: 0o755 });

    const result = spawnSync("/bin/bash", [resolve(__dirname, "../public/install.sh")], {
      cwd: root,
      encoding: "utf8",
      timeout: 30000,
      env: {
        HOME: home,
        SHELL: "/bin/bash",
        PATH: `${shims}:/usr/bin:/bin`,
        PHANTOM_TEST_ALLOW_INSTALLER_OVERRIDES: "1",
        PHANTOM_TAG: "v1.2.3",
        TEST_TAR_LOG: tarLog,
        ...(rollback ? { PHANTOM_TEST_FAIL_AFTER_PROMOTION: "1" } : {}),
      },
    });
    assert.ifError(result.error);
    assert.equal(result.status, rollback ? 1 : 0, result.stderr);

    const downloads = readFileSync(curlLog, "utf8").trim().split("\n").map(JSON.parse);
    assert.equal(downloads.length, 2, "archive and checksum both use the offline stub");
    const destinations = downloads.map((args) => args[args.indexOf("--output") + 1]);
    const stage = dirname(dirname(destinations[0]));
    assert.equal(dirname(stage), parent);
    assert.match(basename(stage), /^\.bin\.install\.[^/]+$/);
    assert.deepEqual(destinations, [join(stage, "download", archive), join(stage, "download", `${archive}.sha256`)]);
    assert.deepEqual(readFileSync(tarLog, "utf8").split("\0"), [
      "--no-same-owner", "-xzf", destinations[0], "-C", join(stage, "candidate"), "",
    ], "tar receives each apostrophe-containing path as a single argument");

    if (rollback) {
      assert.match(result.stderr, /test-only injected failure after promotion/);
      assert.deepEqual(readdirSync(install), ["old-install"]);
      assert.equal(readFileSync(join(install, "old-install"), "utf8"), "previous installation");
    } else {
      assert.ok(result.stdout.includes(`installed to ${install}`));
      assert.ok(result.stderr.includes(`could not update your shell PATH; add ${install} manually`));
      assert.deepEqual(readdirSync(install).sort(), [".phantom-install-source.json", "phantom", "phantom-mcp"]);
      for (const name of ["phantom", "phantom-mcp"]) {
        assert.equal(readFileSync(join(install, name), "utf8"), `#!/bin/sh\necho "${name} 1.2.3"\n`);
      }
    }
    assert.deepEqual(readdirSync(parent), ["bin"], "staging, backup and lock are removed");
    assert.deepEqual(readdirSync(home).sort(), [".bashrc", ".phantom-secrets"], "no PATH temporary files remain");
    assert.equal(readFileSync(rc, "utf8"), "# existing shell config\n");
    assert.deepEqual(readdirSync(root).sort(), [
      "curl.jsonl", "fixture", "owner's home", "payload", "shims", "tar.args",
    ], "no stray artifacts are created from split path words");
  });
}
