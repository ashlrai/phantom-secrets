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
const NOTES_LIMIT = 12000;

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

export type ChangelogCategory = "features" | "fixes" | "performance" | "security" | "improvements" | "docs" | "maintenance" | "reverts" | "fleet";

export const CHANGELOG_CATEGORIES: { id: ChangelogCategory; label: string }[] = [
  { id: "features", label: "Features" },
  { id: "fixes", label: "Fixes" },
  { id: "performance", label: "Performance" },
  { id: "security", label: "Security" },
  { id: "improvements", label: "Improvements" },
  { id: "docs", label: "Documentation" },
  { id: "maintenance", label: "Tests & maintenance" },
  { id: "reverts", label: "Reverts" },
  { id: "fleet", label: "Autonomous fleet tasks" },
];

export type ChangelogItem = { title: string; scope: string | null; pr: number | null; url: string | null; task: string | null };
export type ChangelogSection = { category: ChangelogCategory; label: string; items: ChangelogItem[] };
export type StructuredRelease = WorkbenchChangelogEntry & { sections: ChangelogSection[]; highlights: ChangelogItem[]; compareUrl: string | null; total: number };

const PR_LINE = /^[*-]\s+(.+?)(?:\s+by\s+@[\w.\-\[\]]+)?(?:\s+in\s+(https:\/\/github\.com\/ashlrai\/phantom\/pull\/(\d+)))?\s*$/;
const CONVENTIONAL = /^(feat|feature|fix|perf|refactor|docs|test|tests|ci|build|chore|deps|style|revert|security|sec)(?:\(([^)]{1,60})\))?!?:\s*(.+)$/i;
const BRIDGE = /^bridge(?:\(([^)]+)\))?:\s*(?:BRIDGE_NOTES:\s*)?(.+)$/i;
const HEADING_CATEGORY: [RegExp, ChangelogCategory][] = [
  [/feat|feature|new|added|highlight/i, "features"], [/fix|bug/i, "fixes"], [/perf|speed/i, "performance"],
  [/secur/i, "security"], [/improv|change|refactor/i, "improvements"], [/doc/i, "docs"], [/revert/i, "reverts"],
  [/test|ci|chore|maint|dep|build/i, "maintenance"],
];

function conventionalCategory(type: string): ChangelogCategory {
  const value = type.toLowerCase();
  if (value === "feat" || value === "feature") return "features";
  if (value === "fix") return "fixes";
  if (value === "perf") return "performance";
  if (value === "security" || value === "sec") return "security";
  if (value === "refactor" || value === "style") return "improvements";
  if (value === "docs") return "docs";
  if (value === "revert") return "reverts";
  return "maintenance";
}

function taskCategory(task: string): ChangelogCategory {
  if (/PERF|LATENCY|SPEED/i.test(task)) return "performance";
  if (/SECUR|AUTHDRIFT|SECRET/i.test(task)) return "security";
  if (/DOCS/i.test(task)) return "docs";
  if (/TESTGAP|FLAKY|FIXUP-CI|DEADCODE|CONSOLIDATE|PRUNE|LINT/i.test(task)) return "maintenance";
  if (/ERRMSG|MAINRED|FIX/i.test(task)) return "fixes";
  return "fleet";
}

const capitalize = (value: string) => value.charAt(0).toUpperCase() + value.slice(1);

/** Groups release notes (GitHub generated lists or curated headings) into scannable sections. */
export function structureRelease(entry: WorkbenchChangelogEntry): StructuredRelease {
  const buckets = new Map<ChangelogCategory, ChangelogItem[]>();
  let compareUrl: string | null = null;
  let headingCategory: ChangelogCategory | null = null;
  const add = (category: ChangelogCategory, item: ChangelogItem) => {
    const list = buckets.get(category) ?? [];
    list.push(item);
    buckets.set(category, list);
  };
  for (const rawLine of entry.notes.split("\n")) {
    const line = rawLine.trim();
    if (!line) continue;
    const compare = line.match(/(https:\/\/github\.com\/ashlrai\/phantom\/compare\/[\w.\-]+\.\.\.[\w.\-]+)/);
    if (/full changelog/i.test(line)) { if (compare) compareUrl = compare[1]; continue; }
    const heading = line.match(/^#{1,4}\s+(.+)$/);
    if (heading) {
      headingCategory = /what'?s changed|new contributors/i.test(heading[1]) ? null : HEADING_CATEGORY.find(([pattern]) => pattern.test(heading[1]))?.[1] ?? "improvements";
      continue;
    }
    const match = line.match(PR_LINE);
    if (!match) continue;
    const text = match[1].replace(/\*\*/g, "").trim();
    const url = match[2] ?? null;
    const pr = match[3] ? Number(match[3]) : null;
    if (/^chore\(master\):\s*release\b/i.test(text) || /made their first contribution/i.test(text)) continue;
    const bridge = text.match(BRIDGE);
    if (bridge) {
      const task = (bridge[1] ?? bridge[2]).trim().split(/\s+/)[0];
      add(taskCategory(task), { title: "Fleet task", scope: null, pr, url, task });
      continue;
    }
    const conventional = text.match(CONVENTIONAL);
    if (conventional) {
      const category = conventionalCategory(conventional[1]);
      add(category, { title: capitalize(conventional[3].trim()), scope: conventional[2] ?? null, pr, url, task: null });
      continue;
    }
    add(/^revert/i.test(text) ? "reverts" : headingCategory ?? "improvements", { title: capitalize(text), scope: null, pr, url, task: null });
  }
  const sections = CHANGELOG_CATEGORIES.flatMap(({ id, label }) => {
    const items = buckets.get(id);
    return items?.length ? [{ category: id, label, items }] : [];
  });
  const highlights = sections
    .filter((section) => section.category === "features" || section.category === "performance" || section.category === "fixes" || section.category === "security")
    .flatMap((section) => section.items.filter((item) => !item.task))
    .slice(0, 3);
  const total = sections.reduce((sum, section) => sum + section.items.length, 0);
  return { ...entry, sections, highlights, compareUrl, total };
}

