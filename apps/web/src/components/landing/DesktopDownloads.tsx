"use client";

import { useEffect, useState } from "react";
import type { DesktopDownloads as Downloads, DesktopPlatform } from "@/lib/desktop-downloads";
import { DESKTOP_RELEASES_LATEST } from "@/lib/desktop-downloads";

const PLATFORMS: { id: DesktopPlatform; name: string }[] = [
  { id: "macos", name: "macOS" },
  { id: "windows", name: "Windows" },
  { id: "linux", name: "Linux" },
];

const CLI_INSTALL = "npm install -g @ashlr/phantom";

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

/** Top-of-page desktop downloads: detects the visitor's OS, and every platform stays one click away. */
export function DesktopDownloads({ downloads }: { downloads: Downloads | null }) {
  const [active, setActive] = useState<DesktopPlatform>("macos");
  const [detected, setDetected] = useState<DesktopPlatform | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const platform = detectPlatform();
    setDetected(platform);
    if (platform) setActive(platform);
  }, []);

  const assets = downloads?.platforms[active] ?? [];
  const primary = assets[0];
  const name = PLATFORMS.find((platform) => platform.id === active)?.name ?? "macOS";
  const releaseUrl = downloads?.releaseUrl ?? DESKTOP_RELEASES_LATEST;

  async function copy() {
    try {
      await navigator.clipboard.writeText(CLI_INSTALL);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  }

  return (
    <section className="phm-download" aria-labelledby="desktop-download-title">
      <div className="phm-download__head">
        <h2 id="desktop-download-title">Get the Phantom desktop app</h2>
        {downloads ? <a className="phm-download__version" href={downloads.releaseUrl}>v{downloads.version}</a> : null}
      </div>
      <div className="phm-download__tabs" role="tablist" aria-label="Choose your operating system">
        {PLATFORMS.map((platform) => {
          const ready = (downloads?.platforms[platform.id].length ?? 0) > 0;
          return (
            <button key={platform.id} type="button" role="tab" id={"download-tab-" + platform.id}
              aria-selected={active === platform.id} aria-controls="download-panel"
              className="phm-download__tab" data-ready={ready ? "true" : "false"} onClick={() => setActive(platform.id)}>
              <PlatformIcon id={platform.id} />
              <span>{platform.name}</span>
              {detected === platform.id ? <em>Your OS</em> : null}
            </button>
          );
        })}
      </div>
      <div id="download-panel" role="tabpanel" aria-labelledby={"download-tab-" + active} className="phm-download__panel">
        {primary ? (
          <>
            <div className="phm-download__buttons">
              <a className="phm-download__primary" href={primary.url} data-platform={active}>
                <PlatformIcon id={active} />
                <span><strong>Download for {name}</strong><small>{[primary.detail, formatSize(primary.size)].filter(Boolean).join(" · ")}</small></span>
              </a>
              {assets.slice(1).map((asset) => (
                <a key={asset.url} className="phm-download__alt" href={asset.url}>{asset.label}<small>{asset.detail}</small></a>
              ))}
            </div>
            <p className="phm-download__note">
              Signed release build from <a href={releaseUrl}>GitHub Releases</a>. Prefer the terminal? <code>{CLI_INSTALL}</code>
            </p>
          </>
        ) : (
          <>
            <div className="phm-download__buttons">
              <button type="button" className="phm-download__primary" onClick={copy} data-platform={active}>
                <PlatformIcon id={active} />
                <span><strong>{copied ? "Copied to clipboard" : "Install on " + name}</strong><small><code>{CLI_INSTALL}</code></small></span>
              </button>
              <a className="phm-download__alt" href={releaseUrl}>Release downloads<small>All published builds</small></a>
            </div>
            <p className="phm-download__note">
              The native {name} desktop build is not published yet. On {name}, the <code>phm</code> CLI and web dashboard run today (Node.js 22.15+);
              this button switches to a one-click download the moment a {name} build ships.
            </p>
          </>
        )}
      </div>
    </section>
  );
}
