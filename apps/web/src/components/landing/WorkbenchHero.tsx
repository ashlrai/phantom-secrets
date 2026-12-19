import Link from "next/link";
import Image from "next/image";
import type { WorkbenchRelease } from "@/lib/workbench-release";
import type { DesktopDownloads as Downloads } from "@/lib/desktop-downloads";
import { DesktopDownloads } from "./DesktopDownloads";
import { AgentSetup } from "./AgentSetup";

export function WorkbenchHero({ release, downloads = null }: { release: WorkbenchRelease; downloads?: Downloads | null }) {
  const archive = downloads?.platforms.macos[0];
  return (
    <header className="ph-hero" aria-labelledby="workbench-title">
      <div className="ph-intro">
        <p className="ph-label">Open-source agent workbench</p>
        <h1 id="workbench-title">Your coding agents.<br /><span>One workbench.</span></h1>
        <p className="ph-lead">Bring your agents, models and machines into Phantom. Give each job a clear scope, follow the build and review what changed.</p>
        <div className="ph-actions">
          <div>
            <a className="ph-action ph-primary" href={archive?.url ?? "https://github.com/ashlrai/phantom/releases/latest"}>
              <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4"/>
              </svg>
              {archive ? "Download Desktop" : "Desktop releases"}
            </a>
            <small>macOS · Apple silicon · <a href="https://github.com/ashlrai/phantom/blob/master/desktop/README.md">Install guide</a></small>
          </div>
          <AgentSetup />
        </div>
        <details className="ph-options">
          <summary>Other platforms, CLI &amp; verification</summary>
          <section>
            <p>The Desktop archive is for Apple silicon Macs only. It is locally signed and lacks Apple notarization. Use the managed installer for first setup. Keep Gatekeeper and signature checks enabled.</p>
            <p>For Intel Macs, Windows and Linux use the CLI and local browser workbench. Requires Node.js 22.15+ and Git.</p>
            <div className="ph-links">
              <Link href="/docs/workbench-setup">Install and set up Phantom</Link>
              <a href="/workbench/setup-v1.json">Agent instructions (JSON v1)</a>
            </div>
            <details>
              <summary>CLI, source and release references</summary>
              <div className="ph-links">
                {release && <a href={release.releaseUrl}>Published version on GitHub</a>}
                <a href="/install">CLI instructions</a>
                <a href="/install.json">Install metadata</a>
                <a href="/docs/manifest.json">Documentation manifest</a>
                <a href="/workbench/llms.txt">Agent overview</a>
                <a href="/workbench/llms-full.txt">Full reference</a>
                <a href="/changelog.md">Release notes</a>
                <a href="https://github.com/ashlrai/phantom/releases/latest">Latest GitHub release</a>
                <a href="https://www.npmjs.com/package/@ashlr/phantom">npm registry</a>
                <a href="https://github.com/ashlrai/phantom/blob/master/install.sh">macOS and Linux source script</a>
                <a href="https://github.com/ashlrai/phantom/blob/master/install.ps1">Windows source script</a>
              </div>
              <p>These are reference links. Check the pinned version and its signatures before installing. The workbench CLI is <code>phm</code> (alias <code>ashlr</code>). The separate Secrets CLI is <code>phantom</code>.</p>
            </details>
            <DesktopDownloads downloads={downloads} />
            {release && release.version === downloads?.version
              ? <p><a href={release.registryUrl}>@ashlr/phantom@{release.version}</a> · <code>{release.installCommand}</code>. Check the installed version with <code>phm --version</code>.</p>
              : <p>Release evidence is incomplete. Wait for verified files before installing.</p>}
            <div className="ph-links">
              <a href="#connect-agent">Choose an agent to connect</a>
              <a href="#mcp">MCP setup</a>
            </div>
          </section>
        </details>
      </div>
      <figure className="ph-art" aria-label="Illustrated engineering workflow, not live account status">
        <Image priority unoptimized width={680} height={506} src="/workbench/router.svg"
          alt="Agents and compute feed a scoped job that produces checks and a saved receipt." />
      </figure>
    </header>
  );
}
