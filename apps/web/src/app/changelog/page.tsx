import type { Metadata } from "next";
import { Nav } from "@/components/landing/Nav";
import { SiteFooter } from "@/components/landing/SiteFooter";
import { getWorkbenchChangelog } from "@/lib/workbench-changelog";
import { getWorkbenchRelease, WORKBENCH_INSTALL } from "@/lib/workbench-release";

export const revalidate = 300;

const title = "Changelog | Phantom";
const description = "Every stable Phantom workbench release, read live from GitHub Releases.";

export const metadata: Metadata = {
  title: { absolute: title },
  description,
  alternates: {
    canonical: "https://phm.dev/changelog",
    types: { "text/markdown": "https://phm.dev/changelog.md" },
  },
  openGraph: { title, description, url: "https://phm.dev/changelog", type: "website", images: ["/og-image.png"] },
};

const dateFormat = new Intl.DateTimeFormat("en-US", { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });

export default async function ChangelogPage() {
  const [entries, release] = await Promise.all([getWorkbenchChangelog(), getWorkbenchRelease()]);
  const install = release?.installCommand ?? WORKBENCH_INSTALL;
  return (
    <>
      <Nav />
      <main id="main-content" tabIndex={-1} className="mx-auto w-full max-w-3xl px-5 pb-24 pt-28">
        <p className="text-sm uppercase tracking-[0.18em] opacity-70">Changelog</p>
        <h1 className="mt-3 text-4xl font-semibold tracking-tight">What shipped in <span className="phm-gradient-text">Phantom</span></h1>
        <p className="mt-4 text-base leading-7 opacity-80">
          Stable workbench releases, newest first, refreshed from{" "}
          <a className="underline underline-offset-4" href="https://github.com/ashlrai/phantom/releases">GitHub Releases</a>{" "}
          every five minutes. Agents can read the <a className="underline underline-offset-4" href="/changelog.md">Markdown version</a>.
        </p>
        <pre className="mt-6 overflow-x-auto rounded-lg border border-white/10 bg-black/40 px-4 py-3 text-sm"><code>{install}</code></pre>
        {entries.length === 0 ? (
          <p className="mt-10">Release data is temporarily unavailable. See <a className="underline" href="https://github.com/ashlrai/phantom/releases">GitHub Releases</a>.</p>
        ) : (
          <ol className="mt-12 space-y-12">
            {entries.map((entry, index) => (
              <li key={entry.version} id={"v" + entry.version} className="border-l border-white/10 pl-6">
                <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                  <h2 className="text-2xl font-semibold">
                    <a href={entry.url}>{entry.version}</a>
                  </h2>
                  {index === 0 ? <span className="rounded-full border border-white/20 px-2 py-0.5 text-xs">Latest</span> : null}
                  <time dateTime={entry.publishedAt} className="text-sm opacity-70">
                    {dateFormat.format(new Date(entry.publishedAt))}
                  </time>
                </div>
                {entry.notes ? (
                  <div className="mt-3 whitespace-pre-wrap break-words text-sm leading-6 opacity-80">{entry.notes}</div>
                ) : null}
              </li>
            ))}
          </ol>
        )}
      </main>
      <SiteFooter />
    </>
  );
}
