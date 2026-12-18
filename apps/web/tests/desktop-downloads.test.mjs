import test from "node:test";
import assert from "node:assert/strict";
import { parseDesktopDownloads, DESKTOP_RELEASES_LATEST } from "../src/lib/desktop-downloads.ts";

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
