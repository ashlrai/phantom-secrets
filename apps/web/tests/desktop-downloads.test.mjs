import test from "node:test";
import assert from "node:assert/strict";
import {
  applyReleaseManifest,
  buildVerifyCommand,
  DESKTOP_RELEASES_LATEST,
  fetchReleaseManifest,
  normalizeSha256,
  parseDesktopDownloads,
  pairedDownloads,
  parseReleaseManifest,
} from "../src/lib/desktop-downloads.ts";

const asset = (tag, name, extra = {}) => ({ name, state: "uploaded", size: 52428800, browser_download_url: "https://github.com/ashlrai/phantom/releases/download/" + tag + "/" + name, ...extra });
const release = (tag, assets, extra = {}) => ({
  tag_name: tag, draft: false, prerelease: false, published_at: "2026-12-17T05:50:36Z",
  html_url: "https://github.com/ashlrai/phantom/releases/tag/" + tag, assets, ...extra,
});

test("picks the newest stable release and classifies desktop and cross-platform assets per OS", () => {
  const result = parseDesktopDownloads([
    release("v4.0.9", [], { draft: true, published_at: "2026-12-18T00:00:00Z" }),
    release("v4.0.11-beta.1", [asset("v4.0.11-beta.1", "Phantom_4.0.11_x64-setup.exe")], { prerelease: true, published_at: "2026-12-18T00:00:00Z" }),
    release("v4.0.10", [
      asset("v4.0.10", "Phantom_4.0.10_aarch64.app.tar.gz"),
      asset("v4.0.10", "Phantom_4.0.10_aarch64.app.tar.gz.sig"),
      asset("v4.0.10", "ashlr-phantom-4.0.10.tgz", { size: 47373570 }),
      asset("v4.0.10", "ashlr-phantom-4.0.10.tgz.sig", { size: 512 }),
      asset("v4.0.10", "manifest.json", { size: 3072 }),
      asset("v4.0.10", "latest.json"),
      asset("v4.0.10", "Phantom_4.0.10_x64-setup.exe"),
      asset("v4.0.10", "Phantom_4.0.10_x64_en-US.msi"),
      asset("v4.0.10", "Phantom_4.0.10_amd64.AppImage", { state: "starter" }),
      asset("v4.0.10", "phantom_4.0.10_amd64.deb", { browser_download_url: "https://evil.example/phantom.deb" }),
    ]),
    release("v4.0.6", [asset("v4.0.6", "Phantom_4.0.6_aarch64.app.tar.gz")], { published_at: "2026-12-16T08:21:53Z" }),
  ]);
  assert.equal(result.version, "4.0.10");
  assert.equal(result.releaseUrl, "https://github.com/ashlrai/phantom/releases/tag/v4.0.10");
  assert.deepEqual(result.platforms.macos.map((a) => a.url), ["https://github.com/ashlrai/phantom/releases/download/v4.0.10/Phantom_4.0.10_aarch64.app.tar.gz"]);
  assert.match(result.platforms.macos[0].detail, /Apple silicon/);
  assert.deepEqual(result.platforms.windows.map((a) => a.label), ["Download .msi", "Download .exe"]);
  assert.deepEqual(result.platforms.linux, [], "unuploaded and foreign assets never become links");
  assert.equal(result.cliPackage?.url, "https://github.com/ashlrai/phantom/releases/download/v4.0.10/ashlr-phantom-4.0.10.tgz");
  assert.equal(result.cliPackage?.size, 47373570);
  assert.equal(result.cliSignatureUrl, "https://github.com/ashlrai/phantom/releases/download/v4.0.10/ashlr-phantom-4.0.10.tgz.sig");
  assert.equal(result.manifestUrl, "https://github.com/ashlrai/phantom/releases/download/v4.0.10/manifest.json");
});

test("rejects foreign or unuploaded cross-platform tarballs and manifests", () => {
  const result = parseDesktopDownloads([
    release("v4.0.10", [
      asset("v4.0.10", "ashlr-phantom-4.0.10.tgz", { browser_download_url: "https://evil.example/ashlr-phantom-4.0.10.tgz" }),
      asset("v4.0.10", "ashlr-phantom-4.0.10.tgz.sig", { state: "starter" }),
      asset("v4.0.10", "manifest.json", { browser_download_url: "https://evil.example/manifest.json" }),
    ]),
  ]);
  assert.equal(result.cliPackage, null);
  assert.equal(result.cliSignatureUrl, null);
  assert.equal(result.manifestUrl, null);
});

test("invalid payloads yield no download claims and the fallback is releases/latest", () => {
  assert.equal(parseDesktopDownloads({ message: "rate limited" }), null);
  assert.equal(parseDesktopDownloads([release("v4.0.10", [], { html_url: "https://example.com" })]), null);
  assert.equal(DESKTOP_RELEASES_LATEST, "https://github.com/ashlrai/phantom/releases/latest");
});

const VALID_CLI_SHA = "ebffe61d454672c0121d3898fa4f33313f98e5c32f5ff2bb3d5b3533944171c6";
const VALID_APP_SHA = "98fab62a03e3089598d3a5e028483f90100259c851587f3ad6b052fbc824d517";

test("normalizeSha256 accepts only 64-character hex digests and normalizes to lowercase", () => {
  assert.equal(normalizeSha256(VALID_CLI_SHA.toUpperCase()), VALID_CLI_SHA);
  assert.equal(normalizeSha256(VALID_CLI_SHA.slice(0, 63)), null);
  assert.equal(normalizeSha256(VALID_CLI_SHA + "a"), null);
  assert.equal(normalizeSha256("sha256:" + VALID_CLI_SHA), null);
  assert.equal(normalizeSha256("g".repeat(64)), null);
  assert.equal(normalizeSha256(" " + VALID_CLI_SHA), null);
  assert.equal(normalizeSha256(null), null);
  assert.equal(normalizeSha256(123), null);
});

test("buildVerifyCommand formats OS-specific verification commands and rejects unsafe filenames", () => {
  assert.equal(buildVerifyCommand("linux", "ashlr-phantom-4.0.10.tgz"), "sha256sum ashlr-phantom-4.0.10.tgz");
  assert.equal(buildVerifyCommand("macos", "Phantom_4.0.10_aarch64.app.tar.gz"), "shasum -a 256 Phantom_4.0.10_aarch64.app.tar.gz");
  assert.equal(buildVerifyCommand("windows", "ashlr-phantom-4.0.10.tgz"), "Get-FileHash -Algorithm SHA256 ashlr-phantom-4.0.10.tgz");
  assert.equal(buildVerifyCommand("linux", "bad name.tgz"), null);
  assert.equal(buildVerifyCommand("windows", "../evil.tgz"), null);
  assert.equal(buildVerifyCommand("macos", "a;rm -rf /"), null);
});

test("parseReleaseManifest validates schema, version match, and entry digests independently", () => {
  const manifest = {
    version: "4.0.10",
    cli: {
      filename: "ashlr-phantom-4.0.10.tgz",
      sha256: VALID_CLI_SHA.toUpperCase(),
      url: "https://github.com/ashlrai/phantom/releases/download/v4.0.10/ashlr-phantom-4.0.10.tgz",
    },
    app: {
      filename: "Phantom_4.0.10_aarch64.app.tar.gz",
      sha256: VALID_APP_SHA,
      url: "https://github.com/ashlrai/phantom/releases/download/v4.0.10/Phantom_4.0.10_aarch64.app.tar.gz",
    },
  };
  const parsed = parseReleaseManifest(manifest, "4.0.10");
  assert.equal(parsed?.cli?.sha256, VALID_CLI_SHA);
  assert.equal(parsed?.app?.sha256, VALID_APP_SHA);

  assert.equal(parseReleaseManifest(manifest, "4.0.9"), null, "version mismatch fails safe");
  assert.equal(parseReleaseManifest({ version: "4.0.10", cli: { sha256: "short" } }, "4.0.10"), null);
  assert.equal(parseReleaseManifest({ version: "4.0.10", cli: { sha256: VALID_CLI_SHA, url: "https://evil.example/a.tgz" } }, "4.0.10"), null);
  assert.equal(parseReleaseManifest({ version: "4.0.10", cli: { sha256: VALID_CLI_SHA, filename: "bad name.tgz" } }, "4.0.10"), null);
  assert.equal(parseReleaseManifest(null, "4.0.10"), null);
  assert.equal(parseReleaseManifest([], "4.0.10"), null);

  // Valid CLI hash survives a malformed app entry (and never leaks the malformed app hash)
  const partial = parseReleaseManifest({
    version: "4.0.10",
    cli: { sha256: VALID_CLI_SHA },
    app: { sha256: "not-hex" },
  }, "4.0.10");
  assert.equal(partial?.cli?.sha256, VALID_CLI_SHA);
  assert.equal(partial?.app, null);
});

test("applyReleaseManifest attaches verified digests to matching assets and fails safe on mismatches", () => {
  const base = parseDesktopDownloads([
    release("v4.0.10", [
      asset("v4.0.10", "Phantom_4.0.10_aarch64.app.tar.gz"),
      asset("v4.0.10", "ashlr-phantom-4.0.10.tgz"),
      asset("v4.0.10", "manifest.json"),
    ]),
  ]);

  const enriched = applyReleaseManifest(base, {
    version: "4.0.10",
    cli: {
      filename: "ashlr-phantom-4.0.10.tgz",
      sha256: VALID_CLI_SHA,
      url: "https://github.com/ashlrai/phantom/releases/download/v4.0.10/ashlr-phantom-4.0.10.tgz",
    },
    app: {
      filename: "Phantom_4.0.10_aarch64.app.tar.gz",
      sha256: VALID_APP_SHA,
      url: "https://github.com/ashlrai/phantom/releases/download/v4.0.10/Phantom_4.0.10_aarch64.app.tar.gz",
    },
  });
  assert.equal(enriched.cliPackage?.sha256, VALID_CLI_SHA);
  assert.equal(enriched.platforms.macos[0]?.sha256, VALID_APP_SHA);

  // Mismatched filename or URL must never attach a digest
  const mismatched = applyReleaseManifest(base, {
    version: "4.0.10",
    cli: { filename: "ashlr-phantom-4.0.9.tgz", sha256: VALID_CLI_SHA },
    app: { url: "https://github.com/ashlrai/phantom/releases/download/v4.0.10/Other.app.tar.gz", sha256: VALID_APP_SHA },
  });
  assert.equal(mismatched.cliPackage?.sha256, undefined);
  assert.equal(mismatched.platforms.macos[0]?.sha256, undefined);

  // Invalid manifest leaves downloads untouched
  const fallback = applyReleaseManifest(base, { broken: true });
  assert.equal(fallback.cliPackage?.sha256, undefined);
  assert.equal(fallback.platforms.macos[0]?.sha256, undefined);
});

test("fetchReleaseManifest follows trusted GitHub asset redirects and blocks untrusted targets", async () => {
  const manifestUrl = "https://github.com/ashlrai/phantom/releases/download/v4.0.10/manifest.json";

  const seen = [];
  const okData = await fetchReleaseManifest(manifestUrl, async (url) => {
    seen.push(String(url));
    if (seen.length === 1) {
      return new Response(null, {
        status: 302,
        headers: { location: "https://release-assets.githubusercontent.com/bucket/manifest.json" },
      });
    }
    return new Response(JSON.stringify({ version: "4.0.10", cli: { sha256: VALID_CLI_SHA } }), { status: 200 });
  });
  assert.equal(seen.length, 2);
  assert.equal(okData?.cli?.sha256, VALID_CLI_SHA);

  // Untrusted redirect host is blocked before any second request is sent
  let secondCall = false;
  const blockedHost = await fetchReleaseManifest(manifestUrl, async () => {
    if (secondCall) throw new Error("should not follow untrusted redirect");
    secondCall = true;
    return new Response(null, {
      status: 302,
      headers: { location: "https://evil.example/manifest.json" },
    });
  });
  assert.equal(blockedHost, null);

  // Non-HTTPS redirect is blocked
  const blockedHttp = await fetchReleaseManifest(manifestUrl, async () =>
    new Response(null, {
      status: 302,
      headers: { location: "http://release-assets.githubusercontent.com/manifest.json" },
    }),
  );
  assert.equal(blockedHttp, null);

  // Foreign manifest URL is rejected immediately
  assert.equal(await fetchReleaseManifest("https://evil.example/manifest.json", async () => {
    throw new Error("should not fetch foreign URL");
  }), null);
});

test("only matching paired artifacts with digests and all detached signatures reach the front door", () => {
  const tag = "v1.2.3";
  const app = "Phantom_1.2.3_aarch64.app.tar.gz";
  const cli = "ashlr-phantom-1.2.3.tgz";
  const entry = filename => ({ filename, url: asset(tag, filename).browser_download_url, sha256: "a".repeat(64) });
  const manifest = {
    schemaVersion: 2, version: "1.2.3", repository: { nameWithOwner: "ashlrai/phantom" },
    platform: "darwin-aarch64", kind: "phantom-paired-release", channel: "stable", app: entry(app), cli: entry(cli),
  };
  const assets = [app, cli, "manifest.json"].flatMap(name => [
    asset(tag, name, { digest: "sha256:" + "a".repeat(64) }), asset(tag, name + ".sig"),
  ]);
  const listing = release(tag, assets);
  const result = pairedDownloads(listing, manifest);
  assert.equal(result.appSignatureUrl, manifest.app.url + ".sig");
  assert.equal(result.manifestSignatureUrl, result.manifestUrl + ".sig");
  for (const item of assets) assert.equal(pairedDownloads(release(tag, assets.filter(a => a !== item)), manifest), null);
  for (const override of [{ version: "2.0.0" }, { platform: "x64" }, { channel: "beta" },
    { app: { ...manifest.app, sha256: "b".repeat(64) } }, { cli: { ...manifest.cli, url: "https://example.com" } }]) {
    assert.equal(pairedDownloads(listing, { ...manifest, ...override }), null);
  }
});
