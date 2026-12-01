const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } = require("node:fs");
const { join, resolve } = require("node:path");
const test = require("node:test");

test("public installer warns when PATH backup creation fails and preserves Bash config", async (t) => {
  const { createStagingFixture } = await import("../../../scripts/lib/installer-staging-fixture.mjs");
  const { root, fixture, shims } = createStagingFixture(t, "phantom-public-path-backup-failure-");
  const home = join(root, "home");
  const install = join(root, "bin");
  const rc = join(home, ".bashrc");
  const attempts = join(root, "path-temp-attempts");
  const original = Buffer.from("# existing config\r\nexport EDITOR=vim  ");
  mkdirSync(home);
  writeFileSync(rc, original, { mode: 0o640 });
  const before = statSync(rc);

  // The local fixture supplies the release. Fail closed if curl is called.
  writeFileSync(join(shims, "curl"), "#!/bin/sh\nexit 99\n", { mode: 0o755 });
  writeFileSync(join(shims, "mktemp"), `#!/bin/sh
case "$1" in
  */.phantom-path.*) printf '%s\\n' "$1" >> "$PATH_TEMP_ATTEMPTS" ;;
esac
case "$1" in
  */.phantom-path.before.*) exit 1 ;;
esac
exec /usr/bin/mktemp "$@"
`, { mode: 0o755 });

  const result = spawnSync("/bin/bash", [resolve(__dirname, "../public/install.sh")], {
    cwd: root,
    encoding: "utf8",
    timeout: 30000,
    env: {
      HOME: home,
      SHELL: "/bin/bash",
      PATH: `${shims}:/usr/bin:/bin`,
      PHANTOM_INSTALL_DIR: install,
      PHANTOM_TEST_ALLOW_INSTALLER_OVERRIDES: "1",
      PHANTOM_TEST_LOCAL_RELEASE_DIR: fixture,
      PHANTOM_TAG: "v1.2.3",
      PATH_TEMP_ATTEMPTS: attempts,
    },
  });

  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const warning = `could not update your shell PATH; add ${install} manually`;
  assert.ok(result.stderr.includes(warning), `expected PATH warning on stderr, received: ${result.stderr}`);
  assert.match(result.stdout, /done\. phantom 1\.2\.3 and phantom-mcp 1\.2\.3/);
  assert.doesNotMatch(result.stdout, /added .* to PATH/);
  assert.deepEqual(readdirSync(install).sort(), [".phantom-install-source.json", "phantom", "phantom-mcp"]);
  assert.equal(readFileSync(attempts, "utf8"), `${join(home, ".phantom-path.before.XXXXXX")}\n`,
    "the backup must be the only PATH temp creation attempted");
  assert.deepEqual(readdirSync(home), [".bashrc"]);
  assert.deepEqual(readFileSync(rc), original);
  const after = statSync(rc);
  assert.equal(after.ino, before.ino);
  assert.equal(after.mode, before.mode);
  assert.equal(after.mtimeMs, before.mtimeMs);
});
