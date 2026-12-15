import Link from "next/link";
import type { ReactNode } from "react";
import { WORKBENCH_INSTALL, type WorkbenchRelease } from "@/lib/workbench-release";
import { ProviderOrbit } from "./ProviderOrbit";

const resourceTypes = [
  { name: "Subscriptions", detail: "Through signed-in CLIs" },
  { name: "API credits", detail: "Separately metered usage" },
  { name: "Local models", detail: "Your configured runtime" },
] as const;

const projects = [
  { name: "Phantom Secrets", href: "/secrets", detail: "Local credential boundary" },
  { name: "Locus", href: "https://github.com/ashlrai/locus", detail: "Pin sessions to the right account" },
  { name: "Lexicon", href: "https://lexicon.ashlr.ai", detail: "Correct dictation as you type" },
  { name: "Ashlr MD", href: "https://md.ashlr.ai", detail: "Work with Markdown and MCP" },
  { name: "Ashlr Stack", href: "https://stack.ashlr.ai", detail: "Provision services and vault their keys" },
  { name: "Ashlr Plugin", href: "https://plugin.ashlr.ai", detail: "Token efficiency for coding agents" },
  { name: "WebFetch", href: "https://getwebfetch.com", detail: "Find images by license" },
  { name: "Core Efficiency", href: "https://github.com/ashlrai/ashlr-core-efficiency", detail: "Compress and budget context" },
  { name: "Binshield", href: "https://github.com/ashlrai/binshield", detail: "Inspect package install scripts and binaries" },
] as const;

export function WorkbenchHero({ release, children }: { release: WorkbenchRelease; children?: ReactNode }) {
  return (
    <header className="phantom-workbench" aria-labelledby="workbench-title">
      <div className="phantom-workbench__intro">
        <p className="phantom-workbench__brand">Phantom <span>by AshlrAI</span></p>
        <h1 id="workbench-title">One place for your engineering agents.</h1>
        <p className="phantom-workbench__description">
          Work alongside your agents or give the fleet an outcome. Bring your coding tools,
          separately billed APIs and local models into one workbench for chats, projects and review.
        </p>
        <div className="phantom-workbench__actions">
          <a className="phantom-workbench__primary" href="#connect-agent">Choose an agent to connect</a>
          <Link prefetch={false} className="phantom-workbench__secondary" href="/docs/workbench-setup">
            Install and set up Phantom
          </Link>
          <Link prefetch={false} className="phantom-workbench__secondary" href="/docs/workbench">Read the documentation</Link>
          <a className="phantom-workbench__secondary" href="/secrets">
            Protect credentials with Phantom Secrets
          </a>
          {release?.macDownloadUrl && <a className="phantom-workbench__secondary" href={release.macDownloadUrl}>Download for Mac</a>}
        </div>
      </div>

      <div className="phantom-workbench__diagram" aria-label="Illustrated engineering workflow, not live account status">
        <ul className="phantom-workbench__resources" aria-label="Distinct resource types">
          {resourceTypes.map(({ name, detail }) => (
            <li key={name}><strong>{name}</strong><span>{detail}</span></li>
          ))}
        </ul>
        <ProviderOrbit />
        <div className="phantom-workbench__modes">
          <section><h2>Work with me</h2><p>Converse, guide and inspect a session.</p></section>
          <section><h2>Work for me</h2><p>Steer outcomes and follow fleet progress.</p></section>
        </div>
        <p className="phantom-workbench__loop">Plan <span aria-hidden="true">›</span> Build <span aria-hidden="true">›</span> Verify <span aria-hidden="true">›</span> Review</p>
        <p className="phantom-workbench__tools">MCP and CLI tools require configuration.</p>
      </div>

      <div className="phantom-workbench__installation">
        <p>
          The workbench is distributed as <code>{release ? `@ashlr/phantom@${release.version}` : '@ashlr/phantom'}</code> with the <code>phm</code> CLI.
          {release && <> <a href={release.releaseUrl}>Published release</a> · <a href={release.registryUrl}>npm package</a>.</>}{" "}
          The <code>ashlr</code> alias remains compatible. <code>@ashlr/hub</code> is the legacy package.
        </p>
        <p>Start by installing Phantom on your machine, then connect and configure your tools. A fleet is ready after local setup and permissions are in place.</p>
        <p><code>{release?.installCommand ?? WORKBENCH_INSTALL}</code> · <a href="#mcp">MCP setup</a></p>
      </div>
      {children && <div className="phantom-workbench__stats">{children}</div>}
      <section className="phantom-workbench__ecosystem" aria-labelledby="workbench-projects-title">
        <h2 id="workbench-projects-title">Open-source tools from Ashlr</h2>
        <ul>
          {projects.map(({ name, href, detail }) => <li key={name}><a href={href}><strong>{name}</strong><span>{detail}</span></a></li>)}
        </ul>
        <a href="https://github.com/ashlrai">Browse the Ashlr GitHub organization →</a>
      </section>
    </header>
  );
}
