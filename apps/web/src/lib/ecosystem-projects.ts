// One list of the open-source tools around Phantom, with each project's own logo.
// Logo provenance: public/ecosystem/LOGO-SOURCES.md. Phantom is the P mark; Phantom Secrets keeps the ghost.
export type EcosystemProject = {
  id: string;
  name: string;
  kind: string;
  command: string | null;
  body: string;
  href: string;
  label: string;
  logo: string;
  tile: "dark" | "light";
};

export const ECOSYSTEM_PROJECTS: readonly EcosystemProject[] = [
  { id: "phantom", name: "Phantom", kind: "Workbench", command: "phm", body: "The agent workbench for chats, projects, traces and review, across your subscriptions, API credits and local models.", href: "https://github.com/ashlrai/phantom", label: "github.com/ashlrai/phantom", logo: "/favicon.svg", tile: "dark" },
  { id: "phantom-secrets", name: "Phantom Secrets", kind: "Credentials", command: "phantom", body: "Keeps real API keys out of supported agent paths with a local vault and exact-route injection.", href: "/secrets", label: "phm.dev/secrets", logo: "/secrets-ghost.svg", tile: "dark" },
  { id: "locus", name: "Locus", kind: "Identity", command: "locus", body: "Pins each agent session to one account.", href: "https://github.com/ashlrai/locus", label: "github.com/ashlrai/locus", logo: "/ecosystem/locus.svg", tile: "dark" },
  { id: "lexicon", name: "Lexicon", kind: "Dictation", command: "lexicon", body: "Fixes the words dictation gets wrong.", href: "https://lexicon.ashlr.ai", label: "lexicon.ashlr.ai", logo: "/ecosystem/lexicon.svg", tile: "dark" },
  { id: "ashlr-plugin", name: "ashlr-plugin", kind: "Efficiency", command: "ashlr-plugin", body: "Token-efficiency tools for Claude Code and Codex.", href: "https://plugin.ashlr.ai/", label: "plugin.ashlr.ai", logo: "/ecosystem/ashlr-plugin.svg", tile: "dark" },
  { id: "ashlr-md", name: "Ashlr MD", kind: "Markdown", command: null, body: "A Markdown app with an MCP server.", href: "https://md.ashlr.ai", label: "md.ashlr.ai", logo: "/ecosystem/ashlr-md.svg", tile: "dark" },
  { id: "ashlr-stack", name: "Ashlr Stack", kind: "Provisioning", command: "stack", body: "Provisions services and stores their keys in Phantom Secrets.", href: "https://stack.ashlr.ai", label: "stack.ashlr.ai", logo: "/ecosystem/ashlr-stack.svg", tile: "dark" },
  { id: "binshield", name: "BinShield", kind: "Supply chain", command: null, body: "Inspects package install scripts and binaries.", href: "https://github.com/ashlrai/binshield", label: "github.com/ashlrai/binshield", logo: "/ecosystem/binshield.svg", tile: "dark" },
  { id: "webfetch", name: "WebFetch", kind: "Images", command: null, body: "Finds images by license.", href: "https://getwebfetch.com", label: "getwebfetch.com", logo: "/ecosystem/webfetch.svg", tile: "dark" },
  { id: "core-efficiency", name: "Core Efficiency", kind: "Context", command: null, body: "Compresses and budgets context.", href: "https://github.com/ashlrai/ashlr-core-efficiency", label: "github.com/ashlrai/ashlr-core-efficiency", logo: "/ecosystem/core-efficiency.svg", tile: "dark" },
  { id: "ashlr", name: "Ashlr", kind: "Company", command: null, body: "Builds Phantom and the tools around it, plus custom software and AI agents for businesses.", href: "https://ashlr.ai", label: "ashlr.ai", logo: "/ecosystem/ashlr.png", tile: "light" },
];

export const ECOSYSTEM_BY_ID = Object.fromEntries(ECOSYSTEM_PROJECTS.map((project) => [project.id, project]));
