const { readFileSync } = require("fs");
const { join } = require("path");

const PACKAGE_NAME = "phantom-secrets-mcp";
const SEMVER_SOURCE =
  "(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)" +
  "(?:-((?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(?:\\.(?:0|[1-9][0-9]*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?" +
  "(?:\\+([0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*))?";

function unavailableDependencyDirectoryError() {
  return new Error(
    "dependency-directory-link-or-index-unavailable: Phantom MCP could not read its packaged package.json and could not recover through a nearby installed phantom-secrets-mcp dependency. Reinstall the package so its dependency directory link and package index are restored."
  );
}

function readManifestVersion(manifestPath, readFileSyncImpl = readFileSync) {
  const manifest = JSON.parse(readFileSyncImpl(manifestPath, "utf8"));
  if (manifest?.name !== PACKAGE_NAME) return { found: false, version: null };
  return { found: true, version: manifest.version };
}

function resolvePackagedVersion({
  helperDir = __dirname,
  readFileSyncImpl = readFileSync,
  resolveImpl = require.resolve,
} = {}) {
  const directManifestPath = join(helperDir, "..", "package.json");
  try {
    const { found, version } = readManifestVersion(directManifestPath, readFileSyncImpl);
    if (found) return version;
  } catch {
    // A copied or shimmed helper may not have an adjacent package root. Fall
    // through to the exact dependency lookup instead of trusting cwd or env.
  }

  try {
    const dependencyManifestPath = resolveImpl(`${PACKAGE_NAME}/package.json`, { paths: [helperDir] });
    const { found, version } = readManifestVersion(dependencyManifestPath, readFileSyncImpl);
    if (found) return version;
  } catch {
    // Ignore the underlying resolver detail: it may contain private filesystem
    // paths from the caller's environment. Emit a fixed, actionable refusal.
  }

  throw unavailableDependencyDirectoryError();
}

let VERSION;
try {
  VERSION = resolvePackagedVersion();
} catch (error) {
  if (require.main === module) {
    console.error(error.message);
    process.exit(1);
  }
  throw error;
}

if (typeof VERSION !== "string" || new RegExp(`^${SEMVER_SOURCE}$`).exec(VERSION)?.[0] !== VERSION) {
  throw new Error("invalid packaged Phantom version");
}

module.exports = Object.freeze({ PACKAGE_NAME, VERSION, SEMVER_SOURCE, resolvePackagedVersion });
