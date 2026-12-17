// Desktop and cross-platform downloads for the Phantom workbench, read from GitHub Releases.
// Every link is either an uploaded asset of the newest stable release or a verified
// repository URL, so a platform without a published native wrapper never 404s.

export type DesktopPlatform = "macos" | "windows" | "linux";

export type DesktopAsset = {
  label: string;
  detail: string;
  url: string;
  size: number;
};

export type DesktopDownloads = {
  version: string;
  releaseUrl: string;
  publishedAt: string;
  platforms: Record<DesktopPlatform, DesktopAsset[]>;
  cliPackage: DesktopAsset | null;
  cliSignatureUrl: string | null;
  manifestUrl: string | null;
};

export const DESKTOP_RELEASES_LATEST = "https://github.com/ashlrai/phantom/releases/latest";
export const WINDOWS_INSTALL_SCRIPT = "https://github.com/ashlrai/phantom/blob/master/install.ps1";
export const UNIX_INSTALL_SCRIPT = "https://github.com/ashlrai/phantom/blob/master/install.sh";

const RELEASES = "https://api.github.com/repos/ashlrai/phantom/releases?per_page=30";
const STABLE_TAG = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const CLI_TARBALL = /^ashlr-phantom-(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)\.tgz$/i;
const CLI_TARBALL_SIG = /^ashlr-phantom-(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)\.tgz\.sig$/i;

type Rule = { platform: DesktopPlatform; test: RegExp; label: string; detail: (name: string) => string; rank: number };

const arch = (name: string) => /aarch64|arm64/i.test(name) ? "Apple silicon" : /universal/i.test(name) ? "Universal" : /x64|x86_64|amd64/i.test(name) ? "Intel" : "";
const linuxArch = (name: string) => /aarch64|arm64/i.test(name) ? "ARM64" : "x64";

const RULES: Rule[] = [
  { platform: "macos", test: /\.dmg$/i, label: "Download .dmg", detail: (n) => [arch(n), "disk image"].filter(Boolean).join(" · "), rank: 0 },
  { platform: "macos", test: /\.app\.tar\.gz$/i, label: "Download .app", detail: (n) => [arch(n), "signed app archive"].filter(Boolean).join(" · "), rank: 1 },
  { platform: "windows", test: /\.msi$/i, label: "Download .msi", detail: () => "Windows installer", rank: 0 },
  { platform: "windows", test: /\.exe$/i, label: "Download .exe", detail: () => "Windows setup", rank: 1 },
  { platform: "linux", test: /\.AppImage$/i, label: "Download AppImage", detail: (n) => linuxArch(n) + " · portable", rank: 0 },
  { platform: "linux", test: /\.deb$/i, label: "Download .deb", detail: (n) => linuxArch(n) + " · Debian/Ubuntu", rank: 1 },
  { platform: "linux", test: /\.rpm$/i, label: "Download .rpm", detail: (n) => linuxArch(n) + " · Fedora/RHEL", rank: 2 },
];

function emptyPlatforms(): Record<DesktopPlatform, DesktopAsset[]> {
  return { macos: [], windows: [], linux: [] };
}

/** Turns an untrusted GitHub Releases payload into verified downloads for the newest stable release. */
export function parseDesktopDownloads(input: unknown): DesktopDownloads | null {
  if (!Array.isArray(input)) return null;
  const candidates: { tag: string; publishedAt: string; assets: unknown[] }[] = [];
  for (const raw of input) {
    if (!raw || typeof raw !== "object") continue;
    const release = raw as Record<string, unknown>;
    const tag = release.tag_name;
    if (typeof tag !== "string" || !STABLE_TAG.test(tag)) continue;
    if (release.draft !== false || release.prerelease !== false) continue;
    if (release.html_url !== "https://github.com/ashlrai/phantom/releases/tag/" + tag) continue;
    if (typeof release.published_at !== "string" || !Number.isFinite(Date.parse(release.published_at))) continue;
    candidates.push({ tag, publishedAt: new Date(release.published_at).toISOString(), assets: Array.isArray(release.assets) ? release.assets : [] });
  }
  candidates.sort((a, b) => Date.parse(b.publishedAt) - Date.parse(a.publishedAt));
  const latest = candidates[0];
  if (!latest) return null;

  const prefix = "https://github.com/ashlrai/phantom/releases/download/" + latest.tag + "/";
  const ranked: Record<DesktopPlatform, (DesktopAsset & { rank: number })[]> = { macos: [], windows: [], linux: [] };
  let cliPackage: DesktopAsset | null = null;
  let cliSignatureUrl: string | null = null;
  let manifestUrl: string | null = null;

  for (const raw of latest.assets) {
    if (!raw || typeof raw !== "object") continue;
    const asset = raw as Record<string, unknown>;
    const name = asset.name;
    const url = asset.browser_download_url;
    if (asset.state !== "uploaded" || typeof name !== "string" || typeof url !== "string") continue;
    if (url !== prefix + encodeURIComponent(name).replace(/%2B/g, "+") && url !== prefix + name) continue;
    const size = typeof asset.size === "number" ? asset.size : 0;

    if (name === "manifest.json") {
      manifestUrl = url;
      continue;
    }
    if (CLI_TARBALL_SIG.test(name)) {
      cliSignatureUrl = url;
      continue;
    }
    if (CLI_TARBALL.test(name)) {
      cliPackage = { label: "Download .tgz", detail: "CLI + web workbench · signed package", url, size };
      continue;
    }
    if (/\.(sig|sha256|asc|json)$/i.test(name)) continue;
    const rule = RULES.find((candidate) => candidate.test.test(name));
    if (!rule) continue;
    ranked[rule.platform].push({ label: rule.label, detail: rule.detail(name), url, size, rank: rule.rank });
  }

  const platforms = emptyPlatforms();
  for (const key of Object.keys(ranked) as DesktopPlatform[]) {
    platforms[key] = ranked[key].sort((a, b) => a.rank - b.rank).map(({ label, detail, url, size }) => ({ label, detail, url, size }));
  }
  return {
    version: latest.tag.slice(1),
    releaseUrl: "https://github.com/ashlrai/phantom/releases/tag/" + latest.tag,
    publishedAt: latest.publishedAt,
    platforms,
    cliPackage,
    cliSignatureUrl,
    manifestUrl,
  };
}

export async function getDesktopDownloads(): Promise<DesktopDownloads | null> {
  try {
    const response = await fetch(RELEASES, {
      headers: { accept: "application/vnd.github+json" },
      redirect: "error",
      signal: AbortSignal.timeout(4000),
      next: { revalidate: 300 },
    });
    if (!response.ok) return null;
    return parseDesktopDownloads(await response.json());
  } catch {
    return null;
  }
}
