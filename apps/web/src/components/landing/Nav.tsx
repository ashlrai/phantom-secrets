"use client";

import Image from "next/image";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { capturePostHog } from "@/lib/posthog";
import { legacySecretsDestination } from "@/lib/legacy-secrets-fragment";
import { Github } from "./Icons";

const navigation = [
  { label: "Workbench", href: "/" },
  { label: "Phantom Secrets", href: "/secrets" },
  { label: "How it works", section: "how" },
  { label: "Pricing", href: "/pricing" },
  { label: "Enterprise", href: "/enterprise" },
  { label: "Security", href: "/security" },
  { label: "Docs", href: "/docs" },
  { label: "Ecosystem", href: "/ecosystem" },
  { label: "Changelog", href: "/changelog" },
] as const;

const homeLinks = [
  ["How it works", "#software-factory"], ["Desktop", "#desktop"], ["World", "#world"],
  ["Ecosystem", "#projects"], ["Docs", "/docs/workbench"], ["Changelog", "/changelog"],
] as const;

const navLinkClass =
  "whitespace-nowrap rounded-md px-2 py-2 text-[0.84rem] font-medium text-t2 no-underline transition-colors hover:text-t1 focus-visible:text-t1";

function secretsSectionHref(pathname: string, section: string) {
  return pathname === "/secrets" ? `#${section}` : `/secrets#${section}`;
}

function isCurrentPath(pathname: string, href: string) {
  return pathname === href || pathname.startsWith(`${href}/`);
}

export function Nav({ showStars = true, landing = false }: { showStars?: boolean; landing?: boolean } = {}) {
  const pathname = usePathname();
  const [scrolled, setScrolled] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [starTotal, setStarTotal] = useState<number | null>(null);
  const menuTrigger = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!showStars) return;
    let cancelled = false;
    fetch("/api/github-stars")
      .then((response) => (response.ok ? response.json() : null))
      .then((body: { stars?: unknown } | null) => {
        if (!cancelled && body && typeof body.stars === "number" && Number.isInteger(body.stars) && body.stars >= 0) {
          setStarTotal(body.stars);
        }
      })
      .catch(() => {
        // A missing live count stays hidden. Do not invent a number.
      });
    return () => {
      cancelled = true;
    };
  }, [showStars]);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 8);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  useEffect(() => {
    if (!menuOpen) return;

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !event.defaultPrevented) {
        setMenuOpen(false);
        menuTrigger.current?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [menuOpen]);

  useEffect(() => {
    if (pathname !== "/") return;
    const preserveSecretsBookmark = () => {
      const destination = legacySecretsDestination(pathname, window.location.hash);
      // A document replacement keeps legacy bookmarks from retaining the
      // workbench metadata during Next.js's initial client hydration.
      if (destination) window.location.replace(destination);
    };
    preserveSecretsBookmark();
    window.addEventListener("hashchange", preserveSecretsBookmark);
    return () => window.removeEventListener("hashchange", preserveSecretsBookmark);
  }, [pathname]);

  const isSecretsHome = pathname === "/secrets" || pathname.startsWith("/secrets/");
  const isWorkbenchHome = pathname === "/" || pathname === "/docs" || pathname === "/docs/workbench" || pathname.startsWith("/docs/workbench-");
  const installHref = isWorkbenchHome ? "/docs/workbench-setup" : secretsSectionHref(pathname, "install");
  const githubHref = isWorkbenchHome ? "https://github.com/ashlrai/phantom" : "https://github.com/ashlrai/phantom-secrets";

  if (landing) {
    const links = homeLinks.map(([label, href]) => <a key={href} href={href}>{label}</a>);
    return <nav className="ph-nav" aria-label="Primary navigation">
      <a href="#main-content" className="ph-skip">Skip to main content</a>
      <Link href="/" aria-label="Phantom home" className="ph-brand">
        <Image src="/favicon.svg" alt="" width={36} height={36} priority />Phantom
      </Link>
      <div className="ph-wide">{links}</div>
      <a className="ph-repo" href="https://github.com/ashlrai/phantom" aria-label="View on GitHub — Phantom workbench source">
        <Github aria-hidden /> GitHub
      </a>
      <details className="ph-menu" onKeyDown={event => {
        if (event.key !== "Escape") return;
        event.currentTarget.open = false;
        event.currentTarget.querySelector("summary")?.focus();
      }}>
        <summary aria-label="Navigation menu"><svg aria-hidden="true" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="2" strokeLinecap="round"><path d="M3 6h18M3 12h18M3 18h18"/></svg></summary>
        <div id="mobile-navigation" onClick={event => {
          if (event.target instanceof HTMLAnchorElement) event.currentTarget.closest("details")?.removeAttribute("open");
        }}>{links}</div>
      </details>
    </nav>;
  }

  return (
    <nav
      aria-label="Primary navigation"
      className={[
        "sticky top-0 z-50 w-full",
        "backdrop-blur-md",
        "transition-[border-color,background-color] duration-300",
        scrolled || menuOpen
          ? "border-b border-border/60 bg-bg/95"
          : "border-b border-border bg-bg/80",
      ].join(" ")}
    >
      {/* Dashboard main targets are owned by the authenticated application shell. */}
      {!pathname.startsWith("/dashboard") && (
        <a
          href="#main-content"
          className="fixed left-4 top-4 z-[100] -translate-y-24 rounded-md bg-white px-4 py-2 text-sm font-semibold text-bg shadow-xl transition-transform focus:translate-y-0"
        >
          Skip to main content
        </a>
      )}
      <div className="mx-auto flex h-16 max-w-[1440px] items-center justify-between gap-2 px-3 min-[360px]:gap-4 min-[360px]:px-5 sm:px-7">
        <Link
          href={isSecretsHome ? "/secrets" : "/"}
          aria-label={isSecretsHome ? "Phantom Secrets home" : "Phantom home"}
          className="flex shrink-0 items-center gap-1.5 min-[360px]:gap-2.5 text-t1 no-underline"
          onClick={() => setMenuOpen(false)}
        >
          {isSecretsHome ? (
            <Image src="/secrets-ghost.svg" alt="" width={28} height={28} priority />
          ) : (
            <Image
              src="/favicon.svg"
              alt=""
              width={28}
              height={28}
              priority
            />
          )}
          <span className="font-bold text-[0.82rem] tracking-tight min-[360px]:text-[0.95rem]">{isSecretsHome ? "Phantom Secrets" : "Phantom"}</span>
        </Link>

        <div className="hidden items-center gap-1 xl:flex">
          {navigation.map((item) => {
            const href = "section" in item
              ? secretsSectionHref(pathname, item.section)
              : item.href;
            const active = "href" in item && isCurrentPath(pathname, item.href);

            return (
              <Link
                key={item.label}
                href={href}
                prefetch={pathname === "/" ? false : undefined}
                aria-current={active ? "page" : undefined}
                className={`${navLinkClass} ${active ? "text-t1" : ""}`}
              >
                {item.label}
              </Link>
            );
          })}
        </div>

        <div className="flex items-center gap-2 sm:gap-3">
          <a
            href={githubHref}
            aria-label={isWorkbenchHome ? "View on GitHub — Phantom workbench source" : "View on GitHub — Phantom Secrets source"}
            className="hidden min-h-10 shrink-0 items-center justify-center gap-2 whitespace-nowrap rounded-md border border-border bg-s2 px-3.5 py-2 text-[0.82rem] font-semibold text-t2 no-underline transition-colors hover:border-blue hover:text-t1 sm:inline-flex"
          >
            <Github aria-hidden className="h-3.5 w-3.5" />
            <span className="hidden min-[1440px]:inline">View on GitHub</span>
          </a>
          {showStars && starTotal !== null && (
            <a
              href="https://github.com/ashlrai"
              aria-label={`${starTotal.toLocaleString("en-US")} stars across all public Ashlr repositories on GitHub`}
              className="hidden min-h-10 items-center rounded-md px-2 text-[0.82rem] font-semibold text-t2 no-underline transition-colors hover:text-t1 sm:inline-flex"
            >
              {starTotal.toLocaleString("en-US")} stars
            </a>
          )}

          <Link
            href={installHref}
            prefetch={pathname === "/" ? false : undefined}
            onClick={() => {
              setMenuOpen(false);
              void capturePostHog("nav_get_started_clicked");
            }}
            className="inline-flex min-h-10 items-center whitespace-nowrap rounded-md bg-blue-action px-2.5 py-2 min-[360px]:px-3.5 text-[0.82rem] font-semibold text-white no-underline transition-all duration-200 hover:bg-blue-action-d sm:px-4"
          >
            {isWorkbenchHome ? "Get Phantom" : "Install Secrets"}
          </Link>

          <button
            ref={menuTrigger}
            type="button"
            aria-label={menuOpen ? "Close navigation menu" : "Open navigation menu"}
            aria-expanded={menuOpen}
            aria-controls="mobile-navigation"
            onClick={() => setMenuOpen((open) => !open)}
            className="inline-flex h-10 w-10 items-center justify-center rounded-md border border-border bg-s2 text-t1 transition-colors hover:border-blue xl:hidden"
          >
            <svg
              aria-hidden="true"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.8"
              strokeLinecap="round"
              className="h-5 w-5"
            >
              {menuOpen ? (
                <path d="M6 6l12 12M18 6 6 18" />
              ) : (
                <path d="M4 7h16M4 12h16M4 17h16" />
              )}
            </svg>
          </button>
        </div>
      </div>

      <div
        id="mobile-navigation"
        hidden={!menuOpen}
        className="border-t border-border/70 bg-bg/98 px-5 py-4 shadow-2xl xl:hidden sm:px-7"
      >
        <div className="mx-auto grid max-w-[1200px] gap-1">
          {navigation.map((item) => {
            const href = "section" in item
              ? secretsSectionHref(pathname, item.section)
              : item.href;
            const active = "href" in item && isCurrentPath(pathname, item.href);

            return (
              <Link
                key={item.label}
                href={href}
                aria-current={active ? "page" : undefined}
                onClick={() => setMenuOpen(false)}
                className={`rounded-lg px-3 py-3 text-[0.92rem] font-medium no-underline transition-colors hover:bg-s2 hover:text-t1 ${
                  active ? "bg-s2 text-t1" : "text-t2"
                }`}
              >
                {item.label}
              </Link>
            );
          })}
          <a
            href={githubHref}
            aria-label={isWorkbenchHome ? "View on GitHub — Phantom workbench source" : "View on GitHub — Phantom Secrets source"}
            onClick={() => setMenuOpen(false)}
            className="flex items-center gap-2 rounded-lg px-3 py-3 text-[0.92rem] font-medium text-t2 no-underline transition-colors hover:bg-s2 hover:text-t1 sm:hidden"
          >
            <Github aria-hidden className="h-4 w-4" />
            View on GitHub
          </a>
        </div>
      </div>
    </nav>
  );
}
