import Image from "next/image";
import Link from "next/link";
import { COMMERCIAL_CONTACT } from "@/lib/commercial-offerings";

const linkClass =
  "text-[0.84rem] text-t2 no-underline transition-colors hover:text-t1";

export function SiteFooter({ secrets = false, showMark = true }: { secrets?: boolean; showMark?: boolean } = {}) {
  return (
    <footer className="border-t border-border bg-s1">
      <div className="mx-auto grid max-w-[1200px] gap-10 px-7 py-12 sm:grid-cols-2 lg:grid-cols-[1.5fr_repeat(3,1fr)] lg:py-16">
        <div className="max-w-sm">
          <Link
            href={secrets ? "/secrets" : "/"}
            aria-label={secrets ? "Phantom Secrets home" : "Phantom home"}
            className="inline-flex items-center gap-2.5 text-t1 no-underline"
          >
            {showMark && (secrets
              ? <Image src="/secrets-ghost.svg" alt="Phantom Secrets" width={28} height={28} />
              : <Image src="/favicon.svg" alt="" width={28} height={28} />)}
            <span className="font-bold tracking-tight">{secrets ? "Phantom Secrets" : "Phantom"}</span>
          </Link>
          <p className="mt-4 text-[0.86rem] leading-6 text-t3">
            An engineering workbench and local credential tools for
            working with agents and coordinating an engineering fleet.
          </p>
          <p className="mt-4 text-[0.78rem] leading-5 text-t3">
            Built by{" "}
            <a href="https://ashlr.ai" className="text-t2 underline underline-offset-2 hover:text-blue-b">
              AshlrAI
            </a>
            . Enterprise evaluations are scoped by
            written agreement.
          </p>
        </div>

        <nav aria-label="Product links">
          <h2 className="text-[0.74rem] font-semibold uppercase tracking-[0.14em] text-t2">
            Product
          </h2>
          <ul className="mt-4 space-y-3">
            <li><Link href="/" className={linkClass}>Phantom workbench</Link></li>
            <li><Link href="/docs/workbench" className={linkClass}>Workbench documentation</Link></li>
            <li><Link href="/secrets" className={linkClass}>Phantom Secrets</Link></li>
            <li><Link href="/secrets#use-cases" className={linkClass}>Secrets use cases</Link></li>
            <li>
              <Link href="/secrets#features" className={linkClass}>
                Features
              </Link>
            </li>
            <li>
              <Link href="/pricing" className={linkClass}>
                Pricing
              </Link>
            </li>
            <li>
              <Link href="/security" className={linkClass}>
                Security
              </Link>
            </li>
            <li>
              <Link
                href="/docs"
                className={linkClass}
              >
                Documentation
              </Link>
            </li>
          </ul>
        </nav>

        <nav aria-label="Organization links">
          <h2 className="text-[0.74rem] font-semibold uppercase tracking-[0.14em] text-t2">
            Organizations
          </h2>
          <ul className="mt-4 space-y-3">
            <li>
              <Link href="/enterprise" className={linkClass}>
                Enterprise
              </Link>
            </li>
            <li>
              <a
                href={`mailto:${COMMERCIAL_CONTACT}?subject=Phantom%20organization%20evaluation`}
                className={linkClass}
              >
                Contact Ashlr AI
              </a>
            </li>
          </ul>
        </nav>

        <nav aria-label="Open-source project links">
          <h2 className="text-[0.74rem] font-semibold uppercase tracking-[0.14em] text-t2">
            Open source
          </h2>
          <ul className="mt-4 space-y-3">
            <li>
              <a
                href="https://github.com/ashlrai/phantom"
                className={linkClass}
              >
                Phantom workbench on GitHub
              </a>
            </li>
            <li>
              <a
                href="https://github.com/ashlrai/phantom-secrets"
                className={linkClass}
              >
                Phantom Secrets on GitHub
              </a>
            </li>
            <li>
              <a
                href="https://github.com/ashlrai/phantom-secrets/blob/main/CONTRIBUTING.md"
                className={linkClass}
              >
                Contributing
              </a>
            </li>
            <li>
              <a
                href="https://github.com/ashlrai/phantom-secrets/blob/main/ROADMAP.md"
                className={linkClass}
              >
                Roadmap
              </a>
            </li>
            <li>
              <a
                href="https://github.com/ashlrai/phantom-secrets/blob/main/LICENSE"
                className={linkClass}
              >
                MIT license
              </a>
            </li>
          </ul>
        </nav>
      </div>

      <nav className="phm-footer-family" aria-label="Ashlr ecosystem">
        <a href="https://ashlr.ai">Ashlr</a>
        <Link href="/">Workbench</Link>
        <Link href="/secrets">Secrets</Link>
        <a href="https://stack.ashlr.ai">Stack</a>
        <a href="https://lexicon.ashlr.ai">Lexicon</a>
        <a href="https://plugin.ashlr.ai">Plugin</a>
        <a href="https://locus.ashlr.ai">Locus</a>
        <a href="https://md.ashlr.ai">Ashlr MD</a>
        <Link href="/#phantom-world">Phantom World</Link>
      </nav>

      <div className="border-t border-border/70">
        <div className="mx-auto flex max-w-[1200px] flex-col gap-2 px-7 py-5 text-[0.75rem] text-t3 sm:flex-row sm:items-center sm:justify-between">
          <p>Phantom is MIT-licensed open-source software.</p>
          <p>Hosted services and support require separate commissioning.</p>
        </div>
      </div>
    </footer>
  );
}
