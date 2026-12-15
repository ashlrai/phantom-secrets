import { changelogMarkdown, getWorkbenchChangelog } from "@/lib/workbench-changelog";

export const revalidate = 300;

export async function GET() {
  return new Response(changelogMarkdown(await getWorkbenchChangelog()), {
    headers: {
      "content-type": "text/markdown; charset=utf-8",
      "cache-control": "public, max-age=60, s-maxage=300, stale-while-revalidate=86400",
      Link: '<https://phm.dev/changelog>; rel="canonical"',
    },
  });
}
