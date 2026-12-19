// @ts-check
/**
 * Public GitHub star totals for the Phantom ecosystem.
 * The scope is apps/web/ecosystem-repos.json: "all-public" counts every public repository in the owner organization,
 * or a list of names counts only those. Tokens come from the environment
 * at call time and are never written into history or responses.
 */

/** @typedef {{ owner: string; repos: string[] | null }} EcosystemConfig */
/** @typedef {{ date: string; total: number; repos: Record<string, number> }} StarSnapshot */
/** @typedef {{ schemaVersion: 1; snapshots: StarSnapshot[] }} StarHistory */
/** @typedef {{ name: string; fullName: string; url: string; stars: number }} StarRepo */
/** @typedef {{ since: string | null; stars: number | null }} StarDelta */
/** @typedef {{ schemaVersion: 1; asOf: string; source: "github" | "snapshot"; stale: boolean; total: number; repoCount: number; repos: StarRepo[]; history: StarSnapshot[]; delta: StarDelta }} StarsResponse */
/** @typedef {{ ok: true; fetchedAt: string; total: number; repos: StarRepo[]; snapshot: StarSnapshot }} LiveStars */
/** @typedef {{ ok: false; reason: string; missing?: string }} StarsFailure */
/** @typedef {{ name: string; private: false; visibility?: "public"; stargazers_count: number }} PublicGithubRepo */
/** @typedef {{ ok: true; total: number; repos: StarRepo[]; snapshotRepos: Record<string, number> }} CollectedPublicStars */
/** @typedef {{ ok: true; repos: unknown[] }} OrgReposResult */

const STAR_SCHEMA_VERSION = 1;
const STAR_HISTORY_URL =
  "https://raw.githubusercontent.com/ashlrai/phantom-secrets/star-history/star-history.json";

const DATE = /^\d{4}-\d{2}-\d{2}$/;
const OWNER = /^[A-Za-z0-9-]+$/;
const REPO = /^[A-Za-z0-9._-]+$/;
const FULL_NAME = /^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/;
const MAX_REPOS = 300;
const ALL_PUBLIC = "all-public";
const DELTA_WINDOW_DAYS = 90;
const MAX_SNAPSHOTS = 4000;
const MAX_STARS = 10_000_000;
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** @param {unknown} value @returns {value is Record<string, unknown>} */
function isRecord(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

/** @param {Date} [now] @returns {string} */
function utcDate(now = new Date()) {
  return now.toISOString().slice(0, 10);
}

/** @param {string} value @returns {string} */
function formatUtcDate(value) {
  const date = String(value).slice(0, 10);
  if (!DATE.test(date)) return date;
  const [year, month, day] = date.split("-").map(Number);
  return `${MONTHS[month - 1]} ${day}, ${year}`;
}

/** @param {string} value @returns {string} */
function formatUtcTimestamp(value) {
  const iso = String(value);
  const time = /^T(\d{2}:\d{2})/.exec(iso.slice(10))?.[1];
  return time ? `${formatUtcDate(iso)}, ${time} UTC` : formatUtcDate(iso);
}

/** @param {number} value @returns {string} */
function formatStarCount(value) {
  return new Intl.NumberFormat("en-US").format(value);
}

/** @param {NodeJS.ProcessEnv | undefined} env @returns {string} */
function githubToken(env) {
  for (const key of ["PHANTOM_STARS_GITHUB_TOKEN", "GITHUB_TOKEN"]) {
    const value = env?.[key];
    if (typeof value === "string" && value.trim() !== "") return value.trim();
  }
  return "";
}

/** @param {unknown} value @returns {EcosystemConfig | null} */
function parseConfig(value) {
  if (!isRecord(value)) return null;
  if (typeof value.owner !== "string" || !OWNER.test(value.owner)) return null;
  if (value.repos === ALL_PUBLIC || value.repos === null) return { owner: value.owner, repos: null };
  if (!Array.isArray(value.repos) || value.repos.length === 0 || value.repos.length > MAX_REPOS) return null;
  /** @type {string[]} */
  const repos = [];
  for (const name of value.repos) {
    if (typeof name !== "string" || !REPO.test(name)) return null;
    repos.push(name);
  }
  if (new Set(repos).size !== repos.length) return null;
  return { owner: value.owner, repos };
}

/** @param {unknown} value @returns {value is number} */
function starCount(value) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= MAX_STARS;
}

/** @param {unknown} value @returns {StarSnapshot | null} */
function snapshotFrom(value) {
  if (!isRecord(value)) return null;
  if (typeof value.date !== "string" || !DATE.test(value.date)) return null;
  if (!isRecord(value.repos)) return null;
  /** @type {Record<string, number>} */
  const repos = {};
  for (const [name, stars] of Object.entries(value.repos)) {
    if (!FULL_NAME.test(name) || !starCount(stars)) return null;
    repos[name] = stars;
  }
  const names = Object.keys(repos);
  if (names.length === 0 || names.length > MAX_REPOS) return null;
  const total = names.reduce((sum, name) => sum + repos[name], 0);
  if (!starCount(total) || value.total !== total) return null;
  return { date: value.date, total, repos };
}

/** @param {unknown} value @returns {StarHistory | null} */
function parseHistory(value) {
  if (!isRecord(value) || value.schemaVersion !== STAR_SCHEMA_VERSION) return null;
  if (!Array.isArray(value.snapshots) || value.snapshots.length === 0 || value.snapshots.length > MAX_SNAPSHOTS) return null;
  /** @type {StarSnapshot[]} */
  const snapshots = [];
  for (const entry of value.snapshots) {
    const snapshot = snapshotFrom(entry);
    if (!snapshot) return null;
    snapshots.push(snapshot);
  }
  for (let index = 1; index < snapshots.length; index += 1) {
    if (snapshots[index].date <= snapshots[index - 1].date) return null;
  }
  return { schemaVersion: STAR_SCHEMA_VERSION, snapshots };
}

/** @param {readonly (StarHistory | null | undefined)[]} histories @returns {StarHistory} */
function mergeHistories(histories) {
  /** @type {Map<string, StarSnapshot>} */
  const byDate = new Map();
  for (const history of histories) {
    if (!history || !Array.isArray(history.snapshots)) continue;
    for (const snapshot of history.snapshots) byDate.set(snapshot.date, snapshot);
  }
  const snapshots = [...byDate.values()].sort((left, right) => (left.date < right.date ? -1 : 1));
  if (snapshots.length > MAX_SNAPSHOTS) snapshots.splice(0, snapshots.length - MAX_SNAPSHOTS);
  return { schemaVersion: STAR_SCHEMA_VERSION, snapshots };
}

/** @param {StarHistory} history @param {StarSnapshot} snapshot @returns {StarHistory} */
function upsertSnapshot(history, snapshot) {
  const parsed = snapshotFrom(snapshot);
  if (!parsed) return history;
  return mergeHistories([history, { schemaVersion: STAR_SCHEMA_VERSION, snapshots: [parsed] }]);
}

/**
 * Growth since the oldest snapshot inside the window, counted only on repositories present in both
 * snapshots so that adding a repository never reads as growth. Only positive growth is reported;
 * flat or falling counts return no delta at all.
 * @param {readonly StarSnapshot[]} snapshots
 * @returns {StarDelta}
 */
function deltaFor(snapshots) {
  /** @type {StarDelta} */
  const none = { since: null, stars: null };
  if (!Array.isArray(snapshots) || snapshots.length < 2) return none;
  const latest = snapshots[snapshots.length - 1];
  const cutoff = Date.parse(latest.date) - DELTA_WINDOW_DAYS * 86_400_000;
  const base = snapshots.slice(0, -1).find((snapshot) => Date.parse(snapshot.date) >= cutoff);
  if (!base) return none;
  let gain = 0;
  for (const [name, stars] of Object.entries(base.repos)) {
    if (name in latest.repos) gain += latest.repos[name] - stars;
  }
  return gain > 0 ? { since: base.date, stars: gain } : none;
}

/** @param {unknown} value @returns {value is PublicGithubRepo} */
function isPublicGithubRepo(value) {
  if (!isRecord(value)) return false;
  if (typeof value.name !== "string") return false;
  if (value.private !== false) return false;
  if (value.visibility !== undefined && value.visibility !== "public") return false;
  return starCount(value.stargazers_count);
}

/** @param {string} owner @param {PublicGithubRepo} repo @returns {StarRepo} */
function repoRecord(owner, repo) {
  const fullName = `${owner}/${repo.name}`;
  return {
    name: repo.name,
    fullName,
    url: `https://github.com/${fullName}`,
    stars: repo.stargazers_count,
  };
}

/** @param {unknown} config @param {unknown} orgRepos @returns {CollectedPublicStars | StarsFailure} */
function collectPublicStars(config, orgRepos) {
  const parsed = parseConfig(config);
  if (!parsed) return { ok: false, reason: "config" };
  if (!Array.isArray(orgRepos)) return { ok: false, reason: "github-shape" };
  /** @type {Map<string, PublicGithubRepo>} */
  const byName = new Map();
  for (const repo of orgRepos) {
    if (!isPublicGithubRepo(repo)) continue;
    byName.set(repo.name, repo);
  }
  /** @type {StarRepo[]} */
  const repos = [];
  if (parsed.repos === null) {
    for (const repo of byName.values()) repos.push(repoRecord(parsed.owner, repo));
    if (repos.length === 0 || repos.length > MAX_REPOS) return { ok: false, reason: "incomplete" };
  } else {
    for (const name of parsed.repos) {
      const repo = byName.get(name);
      if (!repo) return { ok: false, reason: "incomplete", missing: name };
      repos.push(repoRecord(parsed.owner, repo));
    }
  }
  repos.sort((left, right) => right.stars - left.stars || (left.name < right.name ? -1 : left.name > right.name ? 1 : 0));
  const total = repos.reduce((sum, repo) => sum + repo.stars, 0);
  const snapshotRepos = Object.fromEntries(repos.map((repo) => [repo.fullName, repo.stars]));
  return { ok: true, total, repos, snapshotRepos };
}

/** @param {string} token @returns {Record<string, string>} */
function githubHeaders(token) {
  /** @type {Record<string, string>} */
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "phm-dev-stars",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (token) headers.Authorization = `Bearer ${token}`;
  return headers;
}

/** @param {string | null} link @returns {string | null} */
function nextGithubPage(link) {
  if (typeof link !== "string" || link === "") return null;
  for (const part of link.split(",")) {
    if (!part.includes('rel="next"')) continue;
    const match = part.match(/<([^>]+)>/);
    if (!match) return null;
    try {
      const url = new URL(match[1]);
      if (url.protocol !== "https:" || url.hostname !== "api.github.com") return null;
      return url.toString();
    } catch {
      return null;
    }
  }
  return null;
}

/** @param {string} owner @param {typeof fetch} fetchImpl @param {string} token @returns {Promise<OrgReposResult | StarsFailure>} */
async function fetchOrgRepos(owner, fetchImpl, token) {
  if (!OWNER.test(owner)) return { ok: false, reason: "config" };
  const headers = githubHeaders(token);
  /** @type {string | null} */
  let url = `https://api.github.com/orgs/${encodeURIComponent(owner)}/repos?per_page=100&type=public`;
  /** @type {unknown[]} */
  const repos = [];
  const signal = typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
    ? AbortSignal.timeout(8000)
    : undefined;
  for (let page = 0; page < 5 && url; page += 1) {
    let response;
    try {
      response = await fetchImpl(url, signal ? { headers, signal, redirect: "error" } : { headers, redirect: "error" });
    } catch {
      return { ok: false, reason: "network" };
    }
    if (!response?.ok) return { ok: false, reason: `github-${response?.status ?? "error"}` };
    /** @type {unknown} */
    let body;
    try {
      body = await response.json();
    } catch {
      return { ok: false, reason: "github-shape" };
    }
    if (!Array.isArray(body)) return { ok: false, reason: "github-shape" };
    // An invalid public row would silently undercount the org. Explicitly private rows
    // remain excluded even if GitHub returns one on a public listing.
    if (body.some((row) => !(isRecord(row) && row.private === true) && !isPublicGithubRepo(row))) {
      return { ok: false, reason: "github-shape" };
    }
    repos.push(...body);
    const link = typeof response.headers?.get === "function" ? response.headers.get("link") : null;
    url = nextGithubPage(link);
    if (!url && link?.includes('rel="next"')) return { ok: false, reason: "incomplete" };
  }
  return url ? { ok: false, reason: "incomplete" } : { ok: true, repos };
}

/** @param {{ config: unknown; fetchImpl: typeof fetch; token: string; now?: Date }} input @returns {Promise<LiveStars | StarsFailure>} */
async function fetchPublicStars({ config, fetchImpl, token, now = new Date() }) {
  const parsed = parseConfig(config);
  if (!parsed) return { ok: false, reason: "config" };
  const listed = await fetchOrgRepos(parsed.owner, fetchImpl, token);
  if (!listed.ok) return listed;
  const collected = collectPublicStars(parsed, listed.repos);
  if (!collected.ok) return collected;
  return {
    ok: true,
    fetchedAt: now.toISOString(),
    total: collected.total,
    repos: collected.repos,
    snapshot: {
      date: utcDate(now),
      total: collected.total,
      repos: collected.snapshotRepos,
    },
  };
}

/** @param {StarSnapshot} snapshot @returns {StarRepo[]} */
function reposFromSnapshot(snapshot) {
  return Object.entries(snapshot.repos)
    .map(([fullName, stars]) => ({
      name: fullName.slice(fullName.indexOf("/") + 1),
      fullName,
      url: `https://github.com/${fullName}`,
      stars,
    }))
    .sort((left, right) => right.stars - left.stars || (left.name < right.name ? -1 : left.name > right.name ? 1 : 0));
}

/** @param {unknown} history @param {{ stale?: boolean; asOf?: string }} [options] @returns {StarsResponse | null} */
function payloadFromHistory(history, options = {}) {
  const parsed = parseHistory(history);
  if (!parsed) return null;
  const latest = parsed.snapshots[parsed.snapshots.length - 1];
  const repos = reposFromSnapshot(latest);
  return {
    schemaVersion: STAR_SCHEMA_VERSION,
    asOf: options.asOf ?? `${latest.date}T00:00:00.000Z`,
    source: "snapshot",
    stale: options.stale === true,
    total: latest.total,
    repoCount: repos.length,
    repos,
    history: parsed.snapshots,
    delta: deltaFor(parsed.snapshots),
  };
}

/** @param {unknown} history @param {LiveStars | StarsFailure | null} live @returns {StarsResponse | null} */
function payloadFromLive(history, live) {
  const parsed = parseHistory(history);
  if (!parsed || !live?.ok) return null;
  const next = upsertSnapshot(parsed, live.snapshot);
  const repos = live.repos;
  return {
    schemaVersion: STAR_SCHEMA_VERSION,
    asOf: live.fetchedAt,
    source: "github",
    stale: false,
    total: live.total,
    repoCount: repos.length,
    repos,
    history: next.snapshots,
    delta: deltaFor(next.snapshots),
  };
}

/** @param {unknown} value @returns {value is StarsResponse} */
function isStarsResponse(value) {
  if (!isRecord(value)) return false;
  if (value.schemaVersion !== STAR_SCHEMA_VERSION) return false;
  if (value.source !== "github" && value.source !== "snapshot") return false;
  if (typeof value.stale !== "boolean" || typeof value.asOf !== "string") return false;
  if (!starCount(value.total) || !starCount(value.repoCount)) return false;
  if (!Array.isArray(value.repos) || value.repos.length !== value.repoCount) return false;
  let total = 0;
  for (const repo of value.repos) {
    if (!isRecord(repo) || typeof repo.name !== "string" || typeof repo.fullName !== "string" || !FULL_NAME.test(repo.fullName)) {
      return false;
    }
    if (repo.url !== `https://github.com/${repo.fullName}`) return false;
    if (!starCount(repo.stars)) return false;
    total += repo.stars;
  }
  if (total !== value.total) return false;
  const history = parseHistory({ schemaVersion: STAR_SCHEMA_VERSION, snapshots: value.history });
  if (!history) return false;
  if (!isRecord(value.delta)) return false;
  const sinceOk = value.delta.since === null || (typeof value.delta.since === "string" && DATE.test(value.delta.since));
  const starsOk = value.delta.stars === null || (typeof value.delta.stars === "number" && Number.isSafeInteger(value.delta.stars) && value.delta.stars > 0);
  return sinceOk && starsOk;
}

module.exports = {
  STAR_SCHEMA_VERSION,
  STAR_HISTORY_URL,
  utcDate,
  formatUtcDate,
  formatUtcTimestamp,
  formatStarCount,
  githubToken,
  parseConfig,
  parseHistory,
  mergeHistories,
  upsertSnapshot,
  deltaFor,
  collectPublicStars,
  fetchOrgRepos,
  fetchPublicStars,
  payloadFromHistory,
  payloadFromLive,
  isStarsResponse,
};
