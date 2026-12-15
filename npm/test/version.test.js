// An empty version string must be rejected, never treated as "no version to check".
const assert = require("assert");
const { spawnSync } = require("child_process");
const { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } = require("fs");
const { tmpdir } = require("os");
const { join } = require("path");

const { parseBinaryVersion } = require("../bin/cli.js");
const candidateVersion = require("../package.json").version;

// Binary output: "phantom " with nothing after it is not a version.
for (const empty of ["phantom \n", "phantom \r\n", "phantom ", Buffer.from("phantom \n"), ""]) {
  assert.strictEqual(parseBinaryVersion(empty), null, JSON.stringify(String(empty)));
}

// Package identity: a package.json with version "" must stop the wrapper at load time (nonzero exit).
const fixtureDir = mkdtempSync(join(tmpdir(), "phantom-empty-version-"));
try {
  const packageDir = join(fixtureDir, "package");
  const binDir = join(packageDir, "bin");
  mkdirSync(binDir, { recursive: true });
  copyFileSync(join(__dirname, "..", "bin", "package-version.js"), join(binDir, "package-version.js"));
  for (const version of ["", " "]) {
    writeFileSync(join(packageDir, "package.json"), JSON.stringify({ name: "phantom-secrets", version }));
    const result = spawnSync(process.execPath, [join(binDir, "package-version.js")], { encoding: "utf8" });
    assert.notStrictEqual(result.status, 0, `version ${JSON.stringify(version)} must exit nonzero`);
    assert.match(result.stderr, /invalid packaged Phantom version/);
  }

  const installedRoot = join(fixtureDir, "consumer", "node_modules", "phantom-secrets");
  const installedBinDir = join(installedRoot, "bin");
  mkdirSync(installedBinDir, { recursive: true });
  copyFileSync(join(__dirname, "..", "bin", "package-version.js"), join(installedBinDir, "package-version.js"));
  const installedManifest = join(installedRoot, "package.json");
  writeFileSync(installedManifest, JSON.stringify({ name: "phantom-secrets", version: candidateVersion }));

  const recovered = spawnSync(process.execPath, [join(installedBinDir, "package-version.js")], {
    encoding: "utf8",
    cwd: fixtureDir,
  });
  assert.strictEqual(recovered.status, 0, recovered.stderr);
  assert.equal(recovered.stdout, "");
  assert.equal(recovered.stderr, "");

  rmSync(installedManifest);
  const missingIndex = spawnSync(process.execPath, [join(installedBinDir, "package-version.js")], {
    encoding: "utf8",
    cwd: fixtureDir,
  });
  assert.notStrictEqual(missingIndex.status, 0, "missing installed package index must fail closed");
  assert.match(missingIndex.stderr, /dependency-directory-link-or-index-unavailable/);
  assert.match(missingIndex.stderr, /Reinstall the package so its dependency directory link and package index are restored\./);
  assert.doesNotMatch(missingIndex.stderr, /phantom-empty-version-|consumer|node_modules/);
  assert.equal(missingIndex.stdout, "");
} finally {
  rmSync(fixtureDir, { recursive: true, force: true });
}

console.log("ok: empty version rejected and dependency lookup stays fail-closed");
