import Link from "next/link";
import type { Metadata, Viewport } from "next";
import { Nav } from "@/components/landing/Nav";
import { SiteFooter } from "@/components/landing/SiteFooter";
import { WorkbenchHero } from "@/components/landing/WorkbenchHero";
import { ProjectMark } from "@/components/brand/ProjectMark";
import { ECOSYSTEM_PROJECTS } from "@/lib/ecosystem-projects";
import "./home.css";
import { EcosystemStars } from "@/components/landing/EcosystemStars";
import { WorkbenchIntegrations } from "@/components/landing/WorkbenchIntegrations";
import { OpenSourceFactory } from "@/components/landing/OpenSourceFactory";
import { WorkbenchStructuredData } from "@/components/landing/WorkbenchStructuredData";
import { getWorkbenchRelease } from "@/lib/workbench-release";
import { getDesktopDownloads } from "@/lib/paired-release";

export const revalidate = 300;
export const viewport: Viewport = { themeColor: "#050f20" };

export const metadata: Metadata = {
  title: { absolute: "Phantom — Engineering agents, together" },
  description: "Phantom by AshlrAI is the open-source software factory: connect coding-agent subscriptions, separately billed APIs, local models and your own machines into one system that plans, builds, verifies and reviews software.",
  alternates: { canonical: "/" },
  openGraph: {
    type: "website",
    siteName: "Phantom",
    title: "Phantom — Engineering agents, together",
    description: "Explore the Phantom engineering workbench and Phantom Secrets, the local credential boundary for supported coding-agent workflows.",
    url: "/",
    locale: "en_US",
    images: [{ url: "/workbench-og.png", width: 1200, height: 630, alt: "Phantom by AshlrAI — one place for engineering agents, with Work with me and Work for me." }],
  },
  twitter: {
    card: "summary_large_image",
    title: "Phantom — Engineering agents, together",
    description: "Work with your agents or steer an engineering fleet. Explore the workbench and Phantom Secrets by AshlrAI.",
    images: ["/workbench-og.png"],
  },
};

export default async function Home() {
  const published = await getWorkbenchRelease();
  const downloads = await getDesktopDownloads(published);
  const release = published && !downloads ? { ...published, macDownloadUrl: null } : published;
  return <div className="ph-home">
    <div className="ph-shell">
      <Nav showStars={false} landing />
      <WorkbenchStructuredData release={release} />
      <main id="main-content" tabIndex={-1}>
        <WorkbenchHero release={release} downloads={downloads} />
        <OpenSourceFactory />
        <details className="ph-connect">
          <summary>Connect your first agent or editor</summary>
          <WorkbenchIntegrations />
          <details>
            <summary>Tool and provider websites</summary>
            <p>These links open third-party sites. Connecting a tool requires local configuration.</p>
            <div className="ph-links">
              <a href="https://github.com">GitHub</a>
              <a href="https://vercel.com">Vercel</a>
              <a href="https://supabase.com">Supabase</a>
              <a href="https://stripe.com">Stripe</a>
              <a href="https://www.cloudflare.com">Cloudflare</a>
              <a href="https://aws.amazon.com">AWS</a>
              <a href="https://slack.com">Slack</a>
              <a href="https://linear.app">Linear</a>
              <a href="https://www.notion.com">Notion</a>
              <a href="https://sentry.io">Sentry</a>
              <a href="https://posthog.com">PostHog</a>
              <a href="https://www.figma.com">Figma</a>
              <a href="https://www.docker.com">Docker</a>
              <a href="https://www.postgresql.org">Postgres</a>
              <a href="https://cursor.com">Cursor</a>
              <a href="https://windsurf.com">Windsurf</a>
              <a href="https://x.ai">xAI</a>
              <a href="https://mistral.ai">Mistral</a>
              <a href="https://www.perplexity.ai">Perplexity</a>
              <a href="https://huggingface.co">Hugging Face</a>
              <a href="/phantom-world/provider-marks-SOURCES.md">Logo credits</a>
            </div>
          </details>
        </details>
        <section id="projects" className="ph-projects" aria-labelledby="projects-title">
          <h2 id="projects-title"><span id="workbench-projects-title">Explore the ecosystem</span></h2>
          <ul>{ECOSYSTEM_PROJECTS.filter(project => project.id !== "phantom").map(({ id, name, href, kind, logo, tile }) =>
            <li key={id} id={id === "phantom-secrets" ? id : undefined}>
              <a href={href}>{id !== "core-efficiency" && <ProjectMark logo={logo} tile={tile} size={36} />}
                <span><strong>{name}</strong><small>{kind}</small></span>
              </a>
            </li>)}</ul>
          <div className="ph-links">
            <Link href="/ecosystem">All projects →</Link>
            <a href="https://github.com/ashlrai">Ashlr on GitHub →</a>
            <a href="https://github.com/ashlrai/phantom/labels/good%20first%20issue">Good first issues →</a>
            <a href="https://github.com/ashlrai/phantom/blob/master/ARCHITECTURE.md">Architecture →</a>
            <a id="built-in-open-title" href="https://github.com/ashlrai/phantom/blob/master/CONTRIBUTING.md">Contribute to Phantom →</a>
          </div>
          <details className="ph-legacy">
            <summary id="secrets-bridge-title">Phantom Secrets guides</summary>
            <div className="ph-links">
              <a href="/secrets#agent">Agent quickstart</a>
              <a id="how" href="/secrets#how">How it works</a>
              <a id="features" href="/secrets#features">Features</a>
              <a id="install" href="/secrets#install">Install Secrets</a>
              <a id="connect" href="/secrets#connect">Connect a client</a>
              <a id="comparison" href="/secrets#comparison">Compare</a>
              <a id="pricing" href="/secrets#pricing">Pricing</a>
              <a id="faq" href="/secrets#faq">FAQ</a>
            </div>
          </details>
          <EcosystemStars />
        </section>
      </main>
    </div>
    <SiteFooter showMark={false} />
  </div>;
}
