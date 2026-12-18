"use client";

import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import type { DesktopAsset, DesktopDownloads as Downloads, DesktopPlatform } from "@/lib/desktop-downloads";
import {
  buildVerifyCommand,
  DESKTOP_RELEASES_LATEST,
  extractAssetFilename,
  normalizeSha256,
  UNIX_INSTALL_SCRIPT,
  WINDOWS_INSTALL_SCRIPT,
} from "@/lib/desktop-downloads";

const PLATFORMS: { id: DesktopPlatform; name: string }[] = [
  { id: "macos", name: "macOS" },
  { id: "windows", name: "Windows" },
  { id: "linux", name: "Linux" },
];

const CLI_INSTALL = "npm install -g @ashlr/phantom@latest";

function detectPlatform(): DesktopPlatform | null {
  if (typeof navigator === "undefined") return null;
  const hinted = (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData?.platform ?? "";
  const source = (hinted + " " + navigator.platform + " " + navigator.userAgent).toLowerCase();
  if (/iphone|ipad|android/.test(source)) return null;
  if (/mac/.test(source)) return "macos";
  if (/win/.test(source)) return "windows";
  if (/linux|x11|cros/.test(source)) return "linux";
  return null;
}

function PlatformIcon({ id }: { id: DesktopPlatform }) {
  if (id === "macos") return <svg viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="M16.4 12.6c0-2.4 2-3.6 2.1-3.6-1.1-1.7-2.9-1.9-3.5-1.9-1.5-.2-2.9.9-3.7.9-.8 0-1.9-.9-3.2-.8-1.6 0-3.1 1-4 2.4-1.7 3-.4 7.4 1.2 9.8.8 1.2 1.8 2.5 3 2.4 1.2 0 1.7-.8 3.1-.8 1.5 0 1.9.8 3.2.8 1.3 0 2.1-1.2 2.9-2.4.9-1.4 1.3-2.7 1.3-2.8 0 0-2.4-.9-2.4-4ZM14 5.4c.7-.8 1.1-1.9 1-3-1 0-2.1.7-2.8 1.5-.6.7-1.2 1.8-1 2.9 1.1.1 2.1-.6 2.8-1.4Z"/></svg>;
  if (id === "windows") return <svg viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="M3 5.3 10.4 4.3v7.1H3V5.3Zm0 13.4 7.4 1v-7H3v6Zm8.2 1.1L21 21v-8.3h-9.8v7.1Zm0-15.6v7.2H21V3l-9.8 1.2Z"/></svg>;
  return <svg viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="M12 2c-2.2 0-3.6 1.9-3.6 4.6 0 1.3.3 2.2-.4 3.4-1 1.6-3.2 4.1-3.2 6.9 0 .6.1 1.1.4 1.6-.9.4-1.7 1-1.7 1.7 0 1 1.7 1.3 3.4 1.6 1 .2 1.8.7 2.6.7.9 0 1.4-.5 1.9-.7h1.2c.5.2 1 .7 1.9.7.8 0 1.6-.5 2.6-.7 1.7-.3 3.4-.6 3.4-1.6 0-.7-.8-1.3-1.7-1.7.3-.5.4-1 .4-1.6 0-2.8-2.2-5.3-3.2-6.9-.7-1.2-.4-2.1-.4-3.4C15.6 3.9 14.2 2 12 2Zm-1.6 4.2c.5 0 .8.6.8 1.2s-.4 1-.8 1-.8-.5-.8-1.1.3-1.1.8-1.1Zm3.2 0c.5 0 .8.5.8 1.1s-.3 1.1-.8 1.1-.8-.4-.8-1 .3-1.2.8-1.2ZM12 9.4c.9 0 2.1.6 2.1 1s-1.2 1.2-2.1 1.2-2.1-.8-2.1-1.2 1.2-1 2.1-1Z"/></svg>;
}

function formatSize(bytes: number) {
  return bytes > 0 ? (bytes / 1048576).toFixed(bytes > 104857600 ? 0 : 1) + " MB" : "";
}

/** Top-of-page downloads: detects the visitor's OS, with direct signed downloads and CLI install for macOS, Windows, and Linux. */
export function DesktopDownloads({ downloads }: { downloads: Downloads | null }) {
  const [active, setActive] = useState<DesktopPlatform>("macos");
  const [detected, setDetected] = useState<DesktopPlatform | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const copyTimer = useRef<number | null>(null);

  useEffect(() => {
    const platform = detectPlatform();
    setDetected(platform);
    if (platform) setActive(platform);
    return () => {
      if (copyTimer.current !== null) window.clearTimeout(copyTimer.current);
    };
  }, []);

  const assets = downloads?.platforms[active] ?? [];
  const primary = assets[0];
  const cliPackage = downloads?.cliPackage ?? null;
  const name = PLATFORMS.find((platform) => platform.id === active)?.name ?? "macOS";
  const releaseUrl = downloads?.releaseUrl ?? DESKTOP_RELEASES_LATEST;
  const manifestUrl = downloads?.manifestUrl ?? null;
  const cliSignatureUrl = downloads?.cliSignatureUrl ?? null;
  const sourceScriptUrl = active === "windows" ? WINDOWS_INSTALL_SCRIPT : UNIX_INSTALL_SCRIPT;
  const sourceScriptLabel = active === "windows" ? "install.ps1" : "install.sh";
  const sourceScriptDetail = active === "windows" ? "PowerShell source installer" : "Shell source installer";
  // Platforms without a native installer ship the signed npm tarball; lead with the npm command,
  // which is the supported install path, and keep the tarball as the signed offline download.
  const cliOnly = !primary && cliPackage !== null;
  const cliPackageName = cliPackage ? extractAssetFilename(cliPackage.url) : null;
  const copiedInstall = copiedId === "install";

  const verifyCandidates: { kind: string; asset: DesktopAsset }[] = [
    ...assets.map((asset) => ({ kind: name + " archive", asset })),
    ...(cliPackage ? [{ kind: "CLI package", asset: cliPackage }] : []),
  ];
  const verifyItems = verifyCandidates.flatMap(({ kind, asset }) => {
    const sha256 = normalizeSha256(asset.sha256);
    const filename = extractAssetFilename(asset.url);
    if (!sha256 || !filename) return [];
    const command = buildVerifyCommand(active, filename);
    if (!command) return [];
    return [{ kind, filename, sha256, command }];
  });

  async function copyText(id: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      if (copyTimer.current !== null) window.clearTimeout(copyTimer.current);
      setCopiedId(id);
      copyTimer.current = window.setTimeout(() => {
        setCopiedId((current) => (current === id ? null : current));
        copyTimer.current = null;
      }, 1600);
    } catch {
      setCopiedId(null);
    }
  }

  function copyCommand() {
    return copyText("install", CLI_INSTALL);
  }

  function handleTabKeyDown(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    let nextIndex: number | null = null;
    if (event.key === "ArrowRight") nextIndex = (index + 1) % PLATFORMS.length;
    else if (event.key === "ArrowLeft") nextIndex = (index - 1 + PLATFORMS.length) % PLATFORMS.length;
    else if (event.key === "Home") nextIndex = 0;
    else if (event.key === "End") nextIndex = PLATFORMS.length - 1;
    if (nextIndex === null) return;
    event.preventDefault();
    const next = PLATFORMS[nextIndex];
    setActive(next.id);
    document.getElementById("download-tab-" + next.id)?.focus();
  }

  return (
    <section className="phm-download" aria-labelledby="desktop-download-title">
      <div className="phm-download__head">
        <h2 id="desktop-download-title">Download Phantom</h2>
        {downloads ? <a className="phm-download__version" href={downloads.releaseUrl}>v{downloads.version}</a> : null}
      </div>
      <div className="phm-download__tabs" role="tablist" aria-label="Choose your operating system">
        {PLATFORMS.map((platform, index) => {
          const hasNative = (downloads?.platforms[platform.id].length ?? 0) > 0;
          const ready = hasNative || cliPackage !== null;
          return (
            <button
              key={platform.id}
              type="button"
              role="tab"
              id={"download-tab-" + platform.id}
              aria-selected={active === platform.id}
              aria-controls="download-panel"
              tabIndex={active === platform.id ? 0 : -1}
              className="phm-download__tab"
              data-ready={ready ? "true" : "false"}
              onClick={() => setActive(platform.id)}
              onKeyDown={(event) => handleTabKeyDown(event, index)}
            >
              <PlatformIcon id={platform.id} />
              <span>{platform.name}</span>
              {detected === platform.id ? <em>Your OS</em> : null}
            </button>
          );
        })}
      </div>
      <div id="download-panel" role="tabpanel" aria-labelledby={"download-tab-" + active} className="phm-download__panel">
        {primary ? (
          <div className="phm-download__buttons">
            <a className="phm-download__primary" href={primary.url} data-platform={active}>
              <PlatformIcon id={active} />
              <span>
                <strong>Download for {name}</strong>
                <small>{[primary.detail, formatSize(primary.size)].filter(Boolean).join(" · ")}</small>
              </span>
            </a>
            {assets.slice(1).map((asset) => (
              <a key={asset.url} className="phm-download__alt" href={asset.url}>
                {asset.label}
                <small>{[asset.detail, formatSize(asset.size)].filter(Boolean).join(" · ")}</small>
              </a>
            ))}
            {cliPackage ? (
              <a className="phm-download__alt" href={cliPackage.url}>
                CLI package (.tgz)
                <small>{["Signed tarball", formatSize(cliPackage.size)].filter(Boolean).join(" · ")}</small>
              </a>
            ) : null}
          </div>
        ) : cliPackage ? (
          <div className="phm-download__buttons">
            <button type="button" className="phm-download__primary" onClick={copyCommand} data-platform={active}>
              <PlatformIcon id={active} />
              <span>
                <strong>{copiedInstall ? "Copied to clipboard" : "Copy install command for " + name}</strong>
                <small><code>{CLI_INSTALL}</code></small>
              </span>
            </button>
            <a className="phm-download__alt" href={cliPackage.url} download={cliPackageName ?? undefined}>
              Signed CLI package (.tgz)
              <small>{["Install with npm", formatSize(cliPackage.size)].filter(Boolean).join(" · ")}</small>
            </a>
          </div>
        ) : (
          <div className="phm-download__buttons">
            <button type="button" className="phm-download__primary" onClick={copyCommand} data-platform={active}>
              <PlatformIcon id={active} />
              <span>
                <strong>{copiedInstall ? "Copied to clipboard" : "Copy install command for " + name}</strong>
                <small><code>{CLI_INSTALL}</code></small>
              </span>
            </button>
            <a className="phm-download__alt" href={releaseUrl}>
              Release downloads
              <small>All published builds</small>
            </a>
          </div>
        )}

        {cliOnly ? null : <div className="phm-download__cmd" aria-label={"Install Phantom via npm on " + name}>
          <code>{CLI_INSTALL}</code>
          <button
            type="button"
            className="phm-download__copy"
            aria-label={"Copy npm install command for " + name}
            onClick={copyCommand}
          >
            {copiedInstall ? "Copied" : "Copy"}
          </button>
        </div>}

        {verifyItems.length > 0 ? (
          <div className="phm-download__verify" role="region" aria-label={"SHA-256 verification for " + name}>
            {verifyItems.map((item) => {
              const cmdId = "verify-cmd:" + item.filename;
              const hashId = "verify-hash:" + item.filename;
              return (
                <div key={item.filename} className="phm-download__verify-item">
                  <div className="phm-download__verify-head">
                    <span>Verify {item.kind}</span>
                    <code>{item.filename}</code>
                  </div>
                  <div className="phm-download__verify-row">
                    <span className="phm-download__verify-key">Verify</span>
                    <code>{item.command}</code>
                    <button
                      type="button"
                      className="phm-download__copy"
                      aria-label={"Copy " + name + " verification command for " + item.filename}
                      onClick={() => copyText(cmdId, item.command)}
                    >
                      {copiedId === cmdId ? "Copied" : "Copy"}
                    </button>
                  </div>
                  <div className="phm-download__verify-row">
                    <span className="phm-download__verify-key">SHA-256</span>
                    <code className="phm-download__hash">{item.sha256}</code>
                    <button
                      type="button"
                      className="phm-download__copy"
                      aria-label={"Copy SHA-256 hash for " + item.filename}
                      onClick={() => copyText(hashId, item.sha256)}
                    >
                      {copiedId === hashId ? "Copied" : "Copy"}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        ) : null}

        <p className="phm-download__note">
          {primary ? (
            <>
              Signed release build from <a href={releaseUrl}>GitHub Releases</a>.
              {active === "macos" ? " Locally signed Apple silicon archive; macOS may ask for Open Anyway on first launch." : ""}{" "}
              Launch the local workbench anytime with <code>phm verse</code>.
            </>
          ) : (
            <>
              {cliOnly ? (
                <>
                  Needs Node.js 22.15+ (npm included) and Git. After installing, run <code>phm --version</code> to confirm, then <code>phm verse</code> to open the local workbench.
                  {cliPackageName ? <> To use the signed package instead, download it and run <code>npm install -g ./{cliPackageName}</code>.</> : null}
                </>
              ) : (
                <>
                  Full <code>phm</code> CLI and local web workbench run natively on {name} (Node.js 22.15+ &amp; Git); run <code>phm verse</code> after installing.
                </>
              )}
              {active === "windows"
                ? " Native .msi/.exe desktop installers are pending release qualification and will appear here automatically once published."
                : active === "linux"
                  ? " Native .AppImage/.deb desktop packages are pending release qualification and will appear here automatically once published."
                  : ""}
            </>
          )}
        </p>

        <div className="phm-download__meta">
          <a href={releaseUrl}>All release assets</a>
          {manifestUrl ? <a href={manifestUrl}>SHA-256 manifest</a> : null}
          {cliSignatureUrl ? <a href={cliSignatureUrl}>Package signature (.sig)</a> : null}
          <a href={sourceScriptUrl} title={sourceScriptDetail + ": builds Phantom from a cloned repository"}>{sourceScriptLabel} (build from source)</a>
        </div>
      </div>
    </section>
  );
}
