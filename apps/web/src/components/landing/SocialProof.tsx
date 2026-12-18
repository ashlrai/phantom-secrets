import { Github } from "./Icons";
import { PUBLIC_RELEASE_TAG } from "@/lib/public-release";

const EVIDENCE = [
  { label: "MIT licensed", href: "https://github.com/ashlrai/phantom-secrets/blob/main/LICENSE" },
  { label: "Rust source", href: "https://github.com/ashlrai/phantom-secrets" },
  { label: `Release ${PUBLIC_RELEASE_TAG}`, href: `https://github.com/ashlrai/phantom-secrets/releases/tag/${PUBLIC_RELEASE_TAG}` },
  { label: "Six native targets", href: `https://github.com/ashlrai/phantom-secrets/releases/tag/${PUBLIC_RELEASE_TAG}` },
  { label: "SHA-256 manifest", href: `https://github.com/ashlrai/phantom-secrets/releases/download/${PUBLIC_RELEASE_TAG}/SHA256SUMS` },
  { label: "SPDX SBOMs", href: `https://github.com/ashlrai/phantom-secrets/releases/tag/${PUBLIC_RELEASE_TAG}` },
  { label: "Threat model", href: "https://github.com/ashlrai/phantom-secrets/blob/main/SECURITY.md" },
] as const;

export function SocialProof() {
  return (
    <details className="elite-hero__evidence">
      <summary>Release evidence · {PUBLIC_RELEASE_TAG}</summary>
      <ul>
        {EVIDENCE.map(({ label, href }) => (
          <li key={label}><a href={href}>{label}</a></li>
        ))}
      </ul>
      <a
        href="https://github.com/ashlrai/phantom-secrets"
        className="inline-flex items-center gap-1.5 text-[0.78rem] font-medium text-t3 no-underline transition-colors hover:text-t1"
      >
        <Github className="h-3.5 w-3.5" aria-hidden="true" />
        View the source on GitHub
      </a>
    </details>
  );
}
