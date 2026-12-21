const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { mkdirSync, readFileSync, readdirSync, writeFileSync } = require("node:fs");
const { join, resolve } = require("node:path");
const test = require("node:test");

for (const existing of [false, true]) {
  test(`public installer preserves an unrelated sibling file during a ${existing ? "fixture upgrade" : "fresh fixture install"}`, async (t) => {
    const { createStagingFixture } = await import("../../../scripts/lib/installer-staging-fixture.mjs");
    const { root, fixture, shims, archive } = createStagingFixture(t, "phantom-public-unrelated-file-");
    const home = join(root, "home");
    const parent = join(home, ".phantom-secrets");
    const install = join(parent, "bin");
    const unrelated = join(parent, "unrelated file.bin");
    const original = Buffer.from([0x00, 0xff, 0x41, 0x0d, 0x0a, 0x20, 0x42]);
    mkdirSync(parent, { recursive: true });
    writeFileSync(unrelated, original);
    if (existing) {
      mkdirSync(install);
      writeFileSync(join(install, "old-install"), "old fixture");
    }

    // Use the checksum-verified local release fixture. Any curl call fails closed.
    writeFileSync(join(shims, "curl"), "#!/bin/sh\nexit 99\n", { mode: 0o755 });
    const result = spawnSync("/bin/bash", [resolve(__dirname, "../public/install.sh")], {
      cwd: root,
      encoding: "utf8",
      timeout: 30000,
      env: {
        HOME: home,
        SHELL: "/bin/bash",
        PATH: `${shims}:/usr/bin:/bin`,
        PHANTOM_TEST_ALLOW_INSTALLER_OVERRIDES: "1",
        PHANTOM_TEST_LOCAL_RELEASE_DIR: fixture,
        PHANTOM_TAG: "v1.2.3",
      },
    });

    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(readFileSync(unrelated), original, "unrelated file bytes must remain identical");
    assert.deepEqual(readdirSync(parent).sort(), ["bin", "unrelated file.bin"], "staging and lock are cleaned up");
    assert.deepEqual(readdirSync(install).sort(), [".phantom-install-source.json", "phantom", "phantom-mcp"]);
    for (const name of ["phantom", "phantom-mcp"]) {
      assert.equal(readFileSync(join(install, name), "utf8"), `#!/bin/sh\necho "${name} 1.2.3"\n`);
    }
    assert.deepEqual(JSON.parse(readFileSync(join(install, ".phantom-install-source.json"), "utf8")), {
      schema_version: 1,
      source: "direct",
      version: "1.2.3",
      target: archive.slice("phantom-".length, -".tar.gz".length),
    });
  });
}
