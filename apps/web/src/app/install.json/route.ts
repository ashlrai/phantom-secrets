import { getWorkbenchRelease, WORKBENCH_INSTALL } from "@/lib/workbench-release";

export const revalidate = 300;

export async function GET() {
  const release = await getWorkbenchRelease();
  return Response.json({
    schemaVersion: 1,
    product: "phantom-workbench",
    packageName: "@ashlr/phantom",
    cli: "phm",
    repository: "https://github.com/ashlrai/phantom",
    latest: release
      ? { version: release.version, publishedAt: release.publishedAt, releaseUrl: release.releaseUrl, registryUrl: release.registryUrl, macDownloadUrl: release.macDownloadUrl }
      : null,
    install: { npm: release?.installCommand ?? WORKBENCH_INSTALL, npmLatest: WORKBENCH_INSTALL + "@latest", verify: "phm --version" },
    changelog: { html: "https://phm.dev/changelog", markdown: "https://phm.dev/changelog.md" },
    agentReferences: { compact: "https://phm.dev/workbench/llms.txt", full: "https://phm.dev/workbench/llms-full.txt", docs: "https://phm.dev/docs/manifest.json" },
  }, { headers: { "cache-control": "public, max-age=60, s-maxage=300, stale-while-revalidate=86400" } });
}
