import type { Metadata } from "next";
import { ProjectMark } from "@/components/brand/ProjectMark";
import { Nav } from "@/components/landing/Nav";
import { SiteFooter } from "@/components/landing/SiteFooter";
import { ECOSYSTEM_PROJECTS } from "@/lib/ecosystem-projects";

const title = "Ecosystem | Phantom";
const description = "The open-source tools around Phantom: identity, dictation, Markdown, token efficiency, credentials and supply-chain security.";

export const metadata: Metadata = {
  title: { absolute: title },
  description,
  alternates: { canonical: "https://phm.dev/ecosystem" },
  openGraph: { title, description, url: "https://phm.dev/ecosystem", type: "website", images: ["/workbench-og.png"] },
  twitter: { card: "summary_large_image", title, description, images: ["/workbench-og.png"] },
};

export default function EcosystemPage() {
  return (
    <>
      <Nav />
      <main id="main-content" tabIndex={-1} className="mx-auto w-full max-w-5xl px-5 pb-24 pt-28">
        <p className="text-sm uppercase tracking-[0.18em] opacity-70">Ecosystem</p>
        <h1 className="mt-3 text-4xl font-semibold tracking-tight">Tools built around <span className="phm-gradient-text">Phantom</span></h1>
        <p className="mt-4 max-w-2xl text-base leading-7 opacity-80">
          Each tool installs and runs on its own. Together they cover what a workbench alone does not:
          who the agent is, what it can see, how it is heard, and what it installs. Phantom is the <strong>P</strong>; Phantom Secrets keeps the ghost.
        </p>
        <ul className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {ECOSYSTEM_PROJECTS.map((project) => (
            <li key={project.id} className="phm-card">
              <a className="phm-card__link" href={project.href}>
                <ProjectMark logo={project.logo} tile={project.tile} />
                <span className="phm-card__text">
                  <span className="phm-card__kind">{project.kind}</span>
                  <strong>{project.name}{project.command ? <code>{project.command}</code> : null}</strong>
                </span>
              </a>
              <p>{project.body}</p>
              <a className="phm-card__url" href={project.href}>{project.label}</a>
            </li>
          ))}
        </ul>
        <p className="mt-10 text-sm opacity-70">
          For agents: <a className="underline underline-offset-4" href="/llms.txt">llms.txt</a>,{" "}
          <a className="underline underline-offset-4" href="/install.json">install.json</a>,{" "}
          <a className="underline underline-offset-4" href="/changelog.md">changelog.md</a> and{" "}
          <a className="underline underline-offset-4" href="/api/stars">star data</a>.
        </p>
      </main>
      <SiteFooter />
    </>
  );
}
