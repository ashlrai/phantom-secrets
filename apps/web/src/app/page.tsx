import type { Metadata } from "next";
import { Nav } from "@/components/landing/Nav";
import { SiteFooter } from "@/components/landing/SiteFooter";
import { WorkbenchHero } from "@/components/landing/WorkbenchHero";
import { PhantomWorldScene } from "@/components/landing/PhantomWorldScene";
import { EcosystemStars } from "@/components/landing/EcosystemStars";
import { WorkbenchIntegrations } from "@/components/landing/WorkbenchIntegrations";
import { OpenSourceFactory } from "@/components/landing/OpenSourceFactory";
import { WorkbenchStructuredData } from "@/components/landing/WorkbenchStructuredData";
import { getWorkbenchRelease } from "@/lib/workbench-release";
import { getDesktopDownloads } from "@/lib/desktop-downloads";

export const revalidate = 300;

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
  const pendingDownloads = getDesktopDownloads();
  const release = await getWorkbenchRelease();
  const downloads = await pendingDownloads;
  return <><Nav showStars={false} /><WorkbenchStructuredData release={release} /><main id="main-content" tabIndex={-1} className="phantom-workbench-surface">
    <WorkbenchHero release={release} downloads={downloads}><EcosystemStars /></WorkbenchHero>
    <div className="phantom-home-content">
      <OpenSourceFactory />
      <PhantomWorldScene />
      <WorkbenchIntegrations />
      <section id="phantom-secrets" className="phantom-secrets-bridge" aria-labelledby="secrets-bridge-title">
        <h2 id="secrets-bridge-title">Phantom Secrets. A boundary for your credentials.</h2>
        <p>The local-first Secrets CLI and MCP server keep real API keys out of supported agent paths. See its installation, client setup and reviewed release evidence on the dedicated product page.</p>
        <a href="/secrets">Explore Phantom Secrets →</a>
        <a href="/secrets#agent">Agent quickstart</a>
        <div className="phantom-workbench__actions">
          <a id="how" href="/secrets#how">How it works</a>
          <a id="features" href="/secrets#features">Secrets features</a>
          <a id="install" href="/secrets#install">Install Secrets</a>
          <a id="connect" href="/secrets#connect">Connect a client</a>
          <a id="comparison" href="/secrets#comparison">Compare the credential boundary</a>
          <a id="pricing" href="/secrets#pricing">Secrets pricing</a>
          <a id="faq" href="/secrets#faq">Secrets questions</a>
        </div>
      </section>
    </div>
  </main><SiteFooter /></>;
}
