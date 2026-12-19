const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const ts = require("typescript");

function load(name, dependencies = {}) {
  const source = fs.readFileSync(path.join(__dirname, "../src", name + ".ts"), "utf8");
  const output = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const exports = {};
  new Function("exports", "require", output)(exports, key => dependencies[key] ?? require(key));
  return exports;
}
const { getDesktopDownloads } = load("lib/paired-release", {
  "./desktop-downloads": load("lib/desktop-downloads"),
});

// Public signed evidence from ashlrai/phantom/releases/tag/v4.0.12.
// No binaries, network, installer or private signing key required.
function fixture() {
  const read = name => fs.readFileSync(path.join(__dirname, "fixtures/paired-workbench", name), "utf8");
  const manifest = JSON.parse(read("manifest.json"));
  const { app, cli, version, source } = manifest;
  const releaseUrl = "https://github.com/ashlrai/phantom/releases/tag/v" + version;
  const release = { version, releaseUrl, macDownloadUrl: app.url };
  const files = {
    "latest.json": JSON.stringify({ version, platforms: { "darwin-aarch64": { signature: app.signature, url: app.url } },
      phantom: { manifestText: read("manifest.json"), signature: read("manifest.json.sig").trim() } }),
    "manifest.json": read("manifest.json"),
    "manifest.json.sig": read("manifest.json.sig"),
    [app.filename + ".sig"]: app.signature,
    [cli.filename + ".sig"]: cli.signature,
  };
  const listing = {
    tag_name: "v" + version, draft: false, prerelease: false, html_url: releaseUrl,
    target_commitish: source.revision, published_at: "2026-12-18T05:48:35Z",
  };
  const prefix = "https://github.com/ashlrai/phantom/releases/download/v" + version + "/";
  function asset(name, size, digest) {
    return { name, size, digest: "sha256:" + digest, state: "uploaded", browser_download_url: prefix + name };
  }
  async function fetchMock(url) {
    if (url === "https://api.github.com/repos/ashlrai/phantom/releases/tags/v" + version) {
      // Recompute evidence digests even for tampered fixtures. A matching
      // transport digest cannot make a forged manifest authentic.
      const assets = Object.entries(files).map(([name, text]) =>
        asset(name, Buffer.byteLength(text), createHash("sha256").update(text).digest("hex")));
      for (const item of [app, cli]) assets.push(asset(item.filename, item.bytes, item.sha256));
      return Response.json({ ...listing, assets });
    }
    if (url.startsWith(prefix) && files[url.slice(prefix.length)]) return new Response(files[url.slice(prefix.length)]);
    return new Response(null, { status: 404 });
  }
  return { release, files, listing, app, cli, fetchMock };
}

test("authenticated paired metadata yields both versioned assets and signed source", async () => {
  const { release, listing, app, cli, fetchMock } = fixture();
  const result = await getDesktopDownloads(release, fetchMock);
  assert.equal(result?.source, listing.target_commitish);
  assert.equal(result.platforms.macos[0].sha256, app.sha256);
  assert.equal(result.cliPackage.sha256, cli.sha256);
  assert.deepEqual(result.platforms.linux, []);
  assert.deepEqual(result.platforms.windows, []);
});

for (const [reason, mutate] of Object.entries({
  "missing updater feed": ({ files }) => { delete files["latest.json"]; },
  "altered manifest": ({ files }) => { files["manifest.json"] += " "; },
  "invalid signature": ({ files }) => { files["manifest.json.sig"] = "AAAA"; },
  "substituted app signature": ({ files, app, cli }) => { files[app.filename + ".sig"] = cli.signature; },
  "missing CLI signature": ({ files, cli }) => { delete files[cli.filename + ".sig"]; },
  "wrong tag source": ({ listing }) => { listing.target_commitish = "0".repeat(40); },
  "wrong digest": ({ app }) => { app.sha256 = "0".repeat(64); },
  "draft": ({ listing }) => { listing.draft = true; },
  "no release": data => { data.release = null; },
})) {
  test("setup stops with " + reason, async () => {
    const data = fixture();
    mutate(data);
    const { GET } = load("app/workbench/setup-v1.json/route", {
      "@/lib/workbench-release": { getWorkbenchRelease: async () => data.release },
      "@/lib/paired-release": { getDesktopDownloads: release => getDesktopDownloads(release, data.fetchMock) },
    });
    const doc = await (await GET()).json();
    assert.equal(doc.mode, "plan-only");
    assert.equal(doc.status, "stop");
    assert.equal(doc.paired, null);
    assert.equal(doc.targets.unknown, "stop");
  });
}
