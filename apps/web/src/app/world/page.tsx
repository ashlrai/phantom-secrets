import type { Metadata } from "next";
import Image from "next/image";
import { Nav } from "@/components/landing/Nav";
import { SiteFooter } from "@/components/landing/SiteFooter";

const title = "Phantom World — The Switchyard";
const description = "Replay a real Phantom software change in The Switchyard, the first playable local chapter of Phantom World. Hosted access is not public.";
const canonical = "https://phm.dev/world";

export const metadata: Metadata = {
  title: { absolute: title },
  description,
  alternates: { canonical },
  openGraph: { title, description, url: canonical, type: "website" },
  twitter: { title, description, card: "summary" },
};

const repo = "https://github.com/ashlrai/phantom-world";
const proof = [
  { number: "01", title: "The change", detail: "Read the public pull request the chapter replays.", href: "https://github.com/ashlrai/phantom/pull/14518" },
  { number: "02", title: "The check", detail: "Inspect the recorded check. Passing a check is evidence, not permission to merge.", href: "https://github.com/ashlrai/phantom/actions/runs/50177037388/job/154739757937" },
  { number: "03", title: "The merge", detail: "See the distinct commit that actually landed on master.", href: "https://github.com/ashlrai/phantom/commit/90d71f5cd4aba3c1d2cd7fef645094e900983418" },
];

export default function WorldPage() {
  return (
    <>
      <Nav />
      <main id="main-content" tabIndex={-1} className="mx-auto w-full max-w-6xl px-5 pb-24 pt-28 text-slate-100 sm:px-8">
        <section aria-labelledby="world-title" className="grid items-center gap-9 rounded-3xl border border-sky-300/25 bg-slate-950/75 p-6 sm:p-10 lg:grid-cols-[1fr_0.85fr]">
          <div>
            <div className="flex items-center gap-3 text-xs font-semibold uppercase tracking-[0.16em] text-sky-200">
              <Image src="/phantom-world/phantom-mark.svg" alt="" width={36} height={36} />
              Phantom World · In development
            </div>
            <h1 id="world-title" className="mt-5 text-4xl font-bold tracking-tight sm:text-6xl">
              Take the controls<br className="hidden sm:block" /> at <span className="phm-gradient-text">The Switchyard.</span>
            </h1>
            <p className="mt-5 max-w-xl text-base leading-7 text-slate-200 sm:text-lg">
              A train is stranded above the city. Take five switches on your own or with a second builder and replay one real Phantom software change. The challenge is knowing when to stop.
            </p>
            <div className="mt-7 flex flex-wrap items-center gap-4">
              <a className="rounded-lg bg-sky-200 px-5 py-3 font-semibold text-slate-950 hover:bg-white focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-sky-300" href={repo}>Explore the source</a>
              <a className="font-semibold text-sky-200 underline underline-offset-4 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-sky-300" href="#world-evidence">See the real evidence</a>
            </div>
          </div>
          <figure className="overflow-hidden rounded-2xl border border-sky-300/20 bg-[radial-gradient(ellipse_at_top,#153359,#080f22_72%)] p-5">
            <svg aria-hidden="true" viewBox="0 0 440 235" className="block h-auto w-full" fill="none">
              <path d="M4 199h432M4 175h432M4 151h432M4 127h432M34 225l85-125m1 125l69-125m15 125l52-125m27 125l37-125m50 125l16-125" stroke="#31557d" opacity=".42" />
              <path d="M32 185 123 104 218 139 306 69 408 97M32 198l91-81 95 35 88-70 102 28" stroke="#56b8f0" strokeWidth="3" strokeLinejoin="round" />
              {[ [32,191], [123,110], [218,145], [306,75], [408,103] ].map(([x,y], i) => (
                <g key={x}><circle cx={x} cy={y} r="16" fill="#0e2442" stroke="#a6e3ff" strokeWidth="2" /><text x={x} y={y + 4} textAnchor="middle" fill="#eaf9ff" fontSize="12" fontWeight="bold">{i + 1}</text></g>
              ))}
            </svg>
            <figcaption className="mt-3 text-sm text-slate-300">Concept diagram: five switches in the first chapter. Not a live map.</figcaption>
          </figure>
        </section>

        <section aria-labelledby="world-modes" className="mt-14">
          <h2 id="world-modes" className="text-3xl font-semibold tracking-tight">Watch. Build. Understand the boundary.</h2>
          <div className="mt-6 grid gap-4 md:grid-cols-3">
            {[
              ["Watch the evidence", "Follow a deterministic replay of a public engineering change. The default chapter uses a recorded snapshot, not a connection to a live fleet."],
              ["Build a route", "Play solo or share turns in two browser profiles. Choose what the evidence supports, and stop when the next move would be unsafe."],
              ["Access locally", "The open-source chapter runs locally from the repository. A hosted version is in development; there is no public hosted access, matchmaking, or invite signup."],
            ].map(([heading, body]) => (
              <article key={heading} className="rounded-2xl border border-sky-300/20 bg-slate-950/60 p-5">
                <h3 className="text-xl font-semibold text-sky-100">{heading}</h3>
                <p className="mt-3 text-sm leading-6 text-slate-300">{body}</p>
              </article>
            ))}
          </div>
          <p className="mt-6 max-w-3xl text-sm leading-6 text-slate-300">
            Phantom owns real work, approvals and publication. Phantom World handles the game and replay. A move in the game cannot authorize engineering work, report fleet usage, or publish a change.
          </p>
        </section>

        <section id="world-evidence" aria-labelledby="world-evidence-title" className="mt-14 scroll-mt-24">
          <h2 id="world-evidence-title" className="text-3xl font-semibold tracking-tight">Three records, one real change.</h2>
          <ol className="mt-6 grid gap-4 md:grid-cols-3">
            {proof.map(({ number, title, detail, href }) => (
              <li key={number} className="rounded-2xl border border-sky-300/20 bg-slate-950/60 p-5">
                <p className="text-sm font-semibold text-sky-300">{number}</p>
                <h3 className="mt-2 text-xl font-semibold">
                  <a className="text-sky-100 underline decoration-sky-300 underline-offset-4 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-sky-300" href={href}>{title}</a>
                </h3>
                <p className="mt-3 text-sm leading-6 text-slate-300">{detail}</p>
              </li>
            ))}
          </ol>
        </section>
      </main>
      <SiteFooter />
    </>
  );
}
