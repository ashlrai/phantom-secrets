// A version missing a numeric component (1.2, 1.2., 1..3) must never be accepted
// as release identity: the output parser returns null and the package loader exits nonzero.
const assert = require("assert");
const { spawnSync } = require("child_process");
const { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } = require("fs");
const { tmpdir } = require("os");
const { join } = require("path");

const { parseBinaryVersion } = require("../bin/cli.js");
const candidateVersion = require("../package.json").version;

const malformedVersions = ["1.2", "1.2.", "1..3", ".1.2", "1.2.x", "1"];

for (const version of malformedVersions) {
  assert.strictEqual(parseBinaryVersion(`phantom-mcp ${version}\n`), null, version);
}

const fixtureDir = mkdtempSync(join(tmpdir(), "phantom-mcp-version-test-"));
try {
  const packageDir = join(fixtureDir, "package");
  mkdirSync(join(packageDir, "bin"), { recursive: true });
  copyFileSync(join(__dirname, "..", "bin", "package-version.js"), join(packageDir, "bin", "package-version.js"));

  for (const version of [...malformedVersions, "1.2.3"]) {
    writeFileSync(join(packageDir, "package.json"), JSON.stringify({ name: "phantom-secrets-mcp", version }));
    const result = spawnSync(process.execPath, [join(packageDir, "bin", "package-version.js")], {
      cwd: packageDir,
      encoding: "utf8",
    });
    if (version === "1.2.3") {
      assert.strictEqual(result.status, 0, "control: well-formed version must load");
    } else {
      assert.notStrictEqual(result.status, 0, `${version} must exit nonzero`);
      assert.match(result.stderr, /invalid packaged Phantom version/, version);
    }
  }

  const installedRoot = join(fixtureDir, "consumer", "node_modules", "phantom-secrets-mcp");
  mkdirSync(join(installedRoot, "bin"), { recursive: true });
  copyFileSync(join(__dirname, "..", "bin", "package-version.js"), join(installedRoot, "bin", "package-version.js"));
  const installedManifest = join(installedRoot, "package.json");
  writeFileSync(installedManifest, JSON.stringify({ name: "phantom-secrets-mcp", version: candidateVersion }));

  const recovered = spawnSync(process.execPath, [join(installedRoot, "bin", "package-version.js")], {
    cwd: installedRoot,
    encoding: "utf8",
  });
  assert.strictEqual(recovered.status, 0, recovered.stderr);
  assert.equal(recovered.stdout, "");
  assert.equal(recovered.stderr, "");

  rmSync(installedManifest);
  const missingIndex = spawnSync(process.execPath, [join(installedRoot, "bin", "package-version.js")], {
    cwd: installedRoot,
    encoding: "utf8",
  });
  assert.notStrictEqual(missingIndex.status, 0, "missing installed package index must fail closed");
  assert.match(missingIndex.stderr, /dependency-directory-link-or-index-unavailable/);
  assert.match(missingIndex.stderr, /Reinstall the package so its dependency directory link and package index are restored\./);
  assert.doesNotMatch(missingIndex.stderr, /phantom-mcp-version-test-|consumer|node_modules/);
  assert.equal(missingIndex.stdout, "");
} finally {
  rmSync(fixtureDir, { recursive: true, force: true });
}

console.log("npm MCP wrapper rejects versions with a missing numeric component and recovers only through the exact dependency package");
