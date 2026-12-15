import { getWorkbenchRelease, WORKBENCH_INSTALL } from "@/lib/workbench-release";

export const revalidate = 300;

// Plain-text install instructions for people and agents: curl -fsSL https://phm.dev/install
export async function GET() {
  const release = await getWorkbenchRelease();
  const lines = [
    "# Phantom workbench (phm CLI) by AshlrAI",
    release ? "# Latest stable release: " + release.version + " (" + release.publishedAt.slice(0, 10) + ")" : "# Latest stable release: see https://github.com/ashlrai/phantom/releases",
    "# Machine-readable form: https://phm.dev/install.json",
    "",
    release?.installCommand ?? WORKBENCH_INSTALL,
    "phm --version",
    "",
    "# Release notes: " + (release?.releaseUrl ?? "https://github.com/ashlrai/phantom/releases"),
    "# Changelog: https://phm.dev/changelog",
    "# Agent setup: https://phm.dev/docs/workbench-agents",
    "",
  ];
  return new Response(lines.join("\n"), {
    headers: {
      "content-type": "text/plain; charset=utf-8",
      "cache-control": "public, max-age=60, s-maxage=300, stale-while-revalidate=86400",
    },
  });
}
