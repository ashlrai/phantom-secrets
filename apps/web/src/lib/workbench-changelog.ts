// Public changelog for the Phantom workbench, read from GitHub Releases.
// Pages revalidate every five minutes, so a new release appears without a redeploy.

export type WorkbenchChangelogEntry = {
  version: string;
  name: string;
  publishedAt: string;
  url: string;
  notes: string;
};

const RELEASES = "https://api.github.com/repos/ashlrai/phantom/releases?per_page=30";
const STABLE_TAG = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const NOTES_LIMIT = 4000;

/** Turns an untrusted GitHub Releases payload into a list of stable releases, newest first. */
export function parseWorkbenchChangelog(input: unknown, limit = 20): WorkbenchChangelogEntry[] {
  if (!Array.isArray(input)) return [];
  const entries: WorkbenchChangelogEntry[] = [];
  for (const raw of input) {
    if (!raw || typeof raw !== "object") continue;
    const release = raw as Record<string, unknown>;
    const tag = release.tag_name;
    if (typeof tag !== "string" || !STABLE_TAG.test(tag)) continue;
    if (release.draft !== false || release.prerelease !== false) continue;
    const url = release.html_url;
    const publishedAt = release.published_at;
    if (typeof url !== "string" || url !== "https://github.com/ashlrai/phantom/releases/tag/" + tag) continue;
    if (typeof publishedAt !== "string" || !Number.isFinite(Date.parse(publishedAt))) continue;
    const body = typeof release.body === "string" ? release.body.replace(/\r\n/g, "\n").trim() : "";
    entries.push({
      version: tag.slice(1),
      name: typeof release.name === "string" && release.name.trim() ? release.name.trim() : "Phantom " + tag.slice(1),
      publishedAt: new Date(publishedAt).toISOString(),
      url,
      notes: body.length > NOTES_LIMIT ? body.slice(0, NOTES_LIMIT).trimEnd() + "\n\n…" : body,
    });
  }
  entries.sort((a, b) => Date.parse(b.publishedAt) - Date.parse(a.publishedAt));
  return entries.slice(0, limit);
}

export async function getWorkbenchChangelog(limit = 20): Promise<WorkbenchChangelogEntry[]> {
  try {
    const response = await fetch(RELEASES, {
      headers: { accept: "application/vnd.github+json" },
      redirect: "error",
      signal: AbortSignal.timeout(4000),
      next: { revalidate: 300 },
    });
    if (!response.ok) return [];
    return parseWorkbenchChangelog(await response.json(), limit);
  } catch {
    return [];
  }
}

export function changelogMarkdown(entries: WorkbenchChangelogEntry[]): string {
  const lines = [
    "# Phantom changelog",
    "",
    "> Stable releases of the Phantom workbench (npm package @ashlr/phantom, phm CLI), newest first. Source: https://github.com/ashlrai/phantom/releases",
    "",
  ];
  if (!entries.length) lines.push("Release data is temporarily unavailable. See https://github.com/ashlrai/phantom/releases.", "");
  for (const entry of entries) {
    lines.push("## " + entry.version + " (" + entry.publishedAt.slice(0, 10) + ")", "", entry.url, "");
    if (entry.notes) lines.push(entry.notes.replace(/^#{1,2} /gm, "### "), "");
  }
  return lines.join("\n");
}
