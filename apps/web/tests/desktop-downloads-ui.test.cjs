const fs = require("node:fs");
const path = require("node:path");
const { JSDOM } = require("jsdom");
const ts = require("typescript");
const assert = require("node:assert/strict");
const test = require("node:test");

const dom = new JSDOM("<!doctype html><html><body></body></html>", { url: "http://localhost/" });
global.window = dom.window;
global.document = dom.window.document;
Object.defineProperty(global, "navigator", { value: dom.window.navigator, configurable: true });
global.HTMLElement = dom.window.HTMLElement;
global.Node = dom.window.Node;

const React = require("react");
const { cleanup, fireEvent, render, screen, waitFor, within } = require("@testing-library/react");

function load(file, dependencies = {}) {
  const source = fs.readFileSync(path.join(__dirname, "../src", file), "utf8");
  const output = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      jsx: ts.JsxEmit.ReactJSX,
      target: ts.ScriptTarget.ES2022,
      esModuleInterop: true,
    },
    fileName: file,
  }).outputText;
  const exports = {};
  new Function("exports", "require", output)(exports, (name) => dependencies[name] ?? require(name));
  return exports;
}

const desktopDownloadsLib = load("lib/desktop-downloads.ts");
const { DesktopDownloads } = load("components/landing/DesktopDownloads.tsx", {
  "@/lib/desktop-downloads": desktopDownloadsLib,
});

const CLI_SHA = "ebffe61d454672c0121d3898fa4f33313f98e5c32f5ff2bb3d5b3533944171c6";
const APP_SHA = "98fab62a03e3089598d3a5e028483f90100259c851587f3ad6b052fbc824d517";

function makeDownloads({ cliSha = CLI_SHA, appSha = APP_SHA } = {}) {
  return {
    version: "4.0.10",
    releaseUrl: "https://github.com/ashlrai/phantom/releases/tag/v4.0.10",
    publishedAt: "2026-12-17T05:50:36.000Z",
    platforms: {
      macos: [
        {
          label: "Download .app",
          detail: "Apple silicon · signed app archive",
          url: "https://github.com/ashlrai/phantom/releases/download/v4.0.10/Phantom_4.0.10_aarch64.app.tar.gz",
          size: 77506153,
          ...(appSha !== undefined ? { sha256: appSha } : {}),
        },
      ],
      windows: [],
      linux: [],
    },
    cliPackage: {
      label: "Download .tgz",
      detail: "CLI + web workbench · signed package",
      url: "https://github.com/ashlrai/phantom/releases/download/v4.0.10/ashlr-phantom-4.0.10.tgz",
      size: 47373570,
      ...(cliSha !== undefined ? { sha256: cliSha } : {}),
    },
    cliSignatureUrl: "https://github.com/ashlrai/phantom/releases/download/v4.0.10/ashlr-phantom-4.0.10.tgz.sig",
    manifestUrl: "https://github.com/ashlrai/phantom/releases/download/v4.0.10/manifest.json",
  };
}

test("DesktopDownloads surfaces SHA-256 hashes and per-OS verify commands with copy actions", async () => {
  const copied = [];
  Object.defineProperty(global.navigator, "clipboard", {
    value: {
      writeText: async (text) => {
        copied.push(text);
      },
    },
    configurable: true,
  });

  render(React.createElement(DesktopDownloads, { downloads: makeDownloads() }));
  try {
    // Select macOS tab explicitly so test is deterministic on Linux/Windows/macOS hosts
    const macTab = screen.getByRole("tab", { name: /macOS/ });
    fireEvent.click(macTab);

    // macOS tab: both app archive and CLI package checksums + shasum -a 256 commands
    const macRegion = screen.getByRole("region", { name: "SHA-256 verification for macOS" });
    assert.ok(within(macRegion).getByText(APP_SHA));
    assert.ok(within(macRegion).getByText("shasum -a 256 Phantom_4.0.10_aarch64.app.tar.gz"));
    assert.ok(within(macRegion).getByText(CLI_SHA));
    assert.ok(within(macRegion).getByText("shasum -a 256 ashlr-phantom-4.0.10.tgz"));

    // Copy macOS app SHA-256 hash
    const copyAppHash = within(macRegion).getByRole("button", {
      name: "Copy SHA-256 hash for Phantom_4.0.10_aarch64.app.tar.gz",
    });
    fireEvent.click(copyAppHash);
    await waitFor(() => assert.equal(copyAppHash.textContent, "Copied"));
    assert.equal(copied.at(-1), APP_SHA);

    // Switch to Windows tab via keyboard ArrowRight from macOS tab
    fireEvent.keyDown(macTab, { key: "ArrowRight" });
    const winRegion = screen.getByRole("region", { name: "SHA-256 verification for Windows" });
    assert.ok(within(winRegion).getByText(CLI_SHA));
    assert.ok(within(winRegion).getByText("Get-FileHash -Algorithm SHA256 ashlr-phantom-4.0.10.tgz"));
    assert.equal(within(winRegion).queryByText(APP_SHA), null);
    assert.ok(screen.getByText(/Windows uses the CLI and browser workbench/));

    // Copy Windows verify command
    const copyWinCmd = within(winRegion).getByRole("button", {
      name: "Copy Windows verification command for ashlr-phantom-4.0.10.tgz",
    });
    fireEvent.click(copyWinCmd);
    await waitFor(() => assert.equal(copyWinCmd.textContent, "Copied"));
    assert.equal(copied.at(-1), "Get-FileHash -Algorithm SHA256 ashlr-phantom-4.0.10.tgz");

    // Switch to Linux tab
    fireEvent.click(screen.getByRole("tab", { name: /Linux/ }));
    const linuxRegion = screen.getByRole("region", { name: "SHA-256 verification for Linux" });
    assert.ok(within(linuxRegion).getByText(CLI_SHA));
    assert.ok(within(linuxRegion).getByText("sha256sum ashlr-phantom-4.0.10.tgz"));
    assert.ok(screen.getByText(/Linux uses the CLI and browser workbench/));

    // Existing meta links preserved
    assert.ok(screen.getByRole("link", { name: "All release assets" }));
    assert.ok(screen.getByRole("link", { name: "SHA-256 manifest" }));
    assert.ok(screen.getByRole("link", { name: "Package signature (.sig)" }));
  } finally {
    cleanup();
  }
});

test("DesktopDownloads fails safe and renders no verification block when hashes are missing or malformed", () => {
  render(
    React.createElement(DesktopDownloads, {
      downloads: makeDownloads({ cliSha: "not-a-valid-sha256", appSha: undefined }),
    }),
  );
  try {
    assert.equal(screen.queryByRole("region", { name: /SHA-256 verification/ }), null);
    assert.equal(screen.queryByText("not-a-valid-sha256"), null);
    assert.ok(screen.getByRole("link", { name: "SHA-256 manifest" }));
    assert.ok(screen.getByRole("link", { name: "Package signature (.sig)" }));
  } finally {
    cleanup();
  }
});

test("setup JSON stops on channel drift and requires approval for matching Desktop and CLI", async () => {
  const downloads = {
    ...makeDownloads(),
    manifestSignatureUrl: makeDownloads().manifestUrl + ".sig",
    appSignatureUrl: makeDownloads().platforms.macos[0].url + ".sig",
  };
  const release = {
    version: downloads.version, macDownloadUrl: downloads.platforms.macos[0].url,
    installCommand: "npm install -g @ashlr/phantom@" + downloads.version,
  };
  for (const record of [null, { ...release, version: "1.0.0" }, { ...release, macDownloadUrl: null }, release]) {
    const { GET } = load("app/workbench/setup-v1.json/route.ts", {
      "@/lib/paired-release": { getDesktopDownloads: async () => downloads },
      "@/lib/workbench-release": { getWorkbenchRelease: async () => record },
    });
    const setup = await (await GET()).json();
    assert.equal(setup.mode, "plan-only");
    assert.equal(setup.schemaVersion, 1);
    if (record === release) {
      assert.equal(setup.paired.desktop.sha256, APP_SHA);
      assert.equal(setup.paired.cli.sha256, CLI_SHA);
      assert.equal(setup.paired.manifestSignature, downloads.manifestSignatureUrl);
      assert.equal(setup.status, "review-required");
    } else {
      assert.equal(setup.status, "stop");
      assert.equal(setup.paired, null);
    }
  }
});
