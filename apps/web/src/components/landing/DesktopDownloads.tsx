"use client";

import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import type { DesktopAsset, DesktopDownloads as Downloads, DesktopPlatform } from "@/lib/desktop-downloads";
import {
  buildVerifyCommand,
  DESKTOP_RELEASES_LATEST,
  extractAssetFilename,
  normalizeSha256,
} from "@/lib/desktop-downloads";

const PLATFORMS: { id: DesktopPlatform; name: string }[] = [
  { id: "macos", name: "macOS" },
  { id: "windows", name: "Windows" },
  { id: "linux", name: "Linux" },
];



function detectPlatform(): DesktopPlatform | null {
  if (typeof navigator === "undefined") return null;
  const hinted = (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData?.platform ?? "";
  const source = (hinted + " " + navigator.platform + " " + navigator.userAgent).toLowerCase();
  if (/iphone|ipad|android|cros/.test(source) || (/mac/.test(source) && navigator.maxTouchPoints > 1)) return null;
  if (/mac/.test(source)) return "macos";
  if (/windows|win32|win64/.test(source)) return "windows";
  if (/linux/.test(source)) return "linux";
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

/** OS detection only selects the appropriate checksum syntax. It never selects a CPU or runs an installer. */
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
        <h2 id="desktop-download-title">Release files</h2>
        {downloads ? <a className="phm-download__version" href={downloads.releaseUrl}>v{downloads.version}</a> : null}
      </div>
      <noscript>
        <style>{".ph-home .phm-download__tabs, .ph-home .phm-download button { display: none }"}</style>
        <p>For the CLI package, use shasum -a 256 on macOS, sha256sum on Linux or Get-FileHash -Algorithm SHA256 in Windows PowerShell, followed by the filename.</p>
      </noscript>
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
        <div className="ph-links">
          {primary && <a href={primary.url}>Mac archive · {formatSize(primary.size)}</a>}
          {cliPackage && <a href={cliPackage.url}>CLI package (.tgz) · {formatSize(cliPackage.size)}</a>}
        </div>
        {!primary && active !== "macos" && <p>{name} uses the CLI and browser workbench.</p>}
        <p>Compare SHA-256 with the authenticated manifest. A matching hash alone does not establish who signed a file.</p>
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

        <div className="ph-links">
          <a href={releaseUrl}>All release assets</a>
          {downloads?.updaterUrl && <a href={downloads.updaterUrl}>Updater metadata</a>}
          {downloads?.source && <a href={"https://github.com/ashlrai/phantom/tree/" + downloads.source}>Release source</a>}
          {manifestUrl && <a href={manifestUrl}>SHA-256 manifest</a>}
          {downloads?.manifestSignatureUrl && <a href={downloads.manifestSignatureUrl}>Manifest signature</a>}
          {downloads?.appSignatureUrl && <a href={downloads.appSignatureUrl}>Mac signature</a>}
          {cliSignatureUrl && <a href={cliSignatureUrl}>Package signature (.sig)</a>}
        </div>
      </div>
    </section>
  );
}
