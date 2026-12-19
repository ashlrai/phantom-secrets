import Image from "next/image";
import Link from "next/link";
import type { ReactNode } from "react";
import { WORKBENCH_INSTALL, type WorkbenchRelease } from "@/lib/workbench-release";
import { ProviderOrbit } from "./ProviderOrbit";
import { DesktopDownloads } from "./DesktopDownloads";
import type { DesktopDownloads as Downloads } from "@/lib/desktop-downloads";
import { ProjectMark } from "@/components/brand/ProjectMark";
import { ECOSYSTEM_PROJECTS } from "@/lib/ecosystem-projects";

const resourceTypes = [
  { name: "Subscriptions", detail: "Through signed-in CLIs" },
  { name: "API credits", detail: "Separately metered usage" },
  { name: "Local models", detail: "Your configured runtime" },
] as const;

const projects = ECOSYSTEM_PROJECTS.filter((project) => !["phantom", "ashlr"].includes(project.id));

export function WorkbenchHero({ release, downloads = null, children }: { release: WorkbenchRelease; downloads?: Downloads | null; children?: ReactNode }) {
  return (
    <header className="phantom-workbench" aria-labelledby="workbench-title">
      <div className="phantom-workbench__intro">
        <p className="phantom-workbench__brand"><Image src="/favicon.svg" alt="" width={32} height={32} priority />Phantom Workbench <span>by Ashlr</span></p>
        <h1 id="workbench-title">One place for your <span>engineering agents.</span></h1>
        <p className="phantom-workbench__description">
          Bring your coding subscriptions, API credits and local models into one open-source workbench.
          Plan, build and review software with the agents you already use.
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
          <a className="phantom-workbench__secondary" href="https://github.com/ashlrai/phantom">Phantom on GitHub</a>
        </div>
      </div>

      <div className="phantom-workbench__diagram" aria-label="Illustrated engineering workflow, not live account status">
        <ProviderOrbit />
      </div>

      <DesktopDownloads downloads={downloads} />
      <div className="phantom-workbench__installation">
        <h2>Connect your own compute</h2>
        <ul className="phantom-workbench__resources" aria-label="Distinct resource types">
          {resourceTypes.map(({ name, detail }) => (
            <li key={name}><strong>{name}</strong><span>{detail}</span></li>
          ))}
        </ul>
        <p>
          The workbench is distributed as <code>{release ? `@ashlr/phantom@${release.version}` : '@ashlr/phantom'}</code> with the <code>phm</code> CLI.
          {release && <> <a href={release.releaseUrl}>Published release</a> · <a href={release.registryUrl}>npm package</a>{release.macDownloadUrl && <> · <a href={release.macDownloadUrl}>signed macOS archive</a></>}{downloads?.cliPackage && <> · <a href={downloads.cliPackage.url}>signed CLI package (.tgz)</a></>}.</>}{" "}
          The <code>ashlr</code> alias remains compatible. <code>@ashlr/hub</code> is the legacy package.
        </p>
        <p>Start by installing Phantom on your machine, then connect and configure your tools. A fleet is ready after local setup and permissions are in place.</p>
        <p><code>{release?.installCommand ?? WORKBENCH_INSTALL}</code> · <a href="#mcp">MCP setup</a></p>
      </div>
      {children && <div className="phantom-workbench__stats">{children}</div>}
      <section className="phantom-workbench__ecosystem" aria-labelledby="workbench-projects-title">
        <h2 id="workbench-projects-title">Open-source tools from Ashlr</h2>
        <ul>
          {projects.map(({ id, name, href, kind, logo, tile }) => <li key={id}><a href={href}><ProjectMark logo={logo} tile={tile} size={36} /><span className="phantom-workbench__project"><strong>{name}</strong><span>{kind}</span></span></a></li>)}
        </ul>
        <a href="/ecosystem">See the whole ecosystem →</a>{" "}<a href="https://github.com/ashlrai">Browse the Ashlr GitHub organization →</a>
      </section>
    </header>
  );
}
