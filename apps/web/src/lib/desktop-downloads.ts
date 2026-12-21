// Desktop and cross-platform downloads for the Phantom workbench, read from GitHub Releases.
// Every link is either an uploaded asset of the newest stable release or a verified
// repository URL, so a platform without a published native wrapper never 404s.

export type DesktopPlatform = "macos" | "windows" | "linux";

export type DesktopAsset = {
  label: string;
  detail: string;
  url: string;
  size: number;
  sha256?: string;
};

export type ReleaseManifestEntry = {
  sha256: string;
  filename: string | null;
  url: string | null;
};

export type ReleaseManifestChecksums = {
  version: string;
  cli: ReleaseManifestEntry | null;
  app: ReleaseManifestEntry | null;
};

export type DesktopDownloads = {
  version: string;
  releaseUrl: string;
  publishedAt: string;
  platforms: Record<DesktopPlatform, DesktopAsset[]>;
  cliPackage: DesktopAsset | null;
  cliSignatureUrl: string | null;
  manifestUrl: string | null;
  source?: string;
  updaterUrl?: string;
  manifestSignatureUrl?: string;
  appSignatureUrl?: string;
};

export const DESKTOP_RELEASES_LATEST = "https://github.com/ashlrai/phantom/releases/latest";
export const WINDOWS_INSTALL_SCRIPT = "https://github.com/ashlrai/phantom/blob/master/install.ps1";
export const UNIX_INSTALL_SCRIPT = "https://github.com/ashlrai/phantom/blob/master/install.sh";

const DOWNLOAD_PREFIX = "https://github.com/ashlrai/phantom/releases/download/";
const STABLE_TAG = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const CLI_TARBALL = /^ashlr-phantom-(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)\.tgz$/i;
const CLI_TARBALL_SIG = /^ashlr-phantom-(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)\.tgz\.sig$/i;
const SHA256_HEX = /^[a-f0-9]{64}$/i;
const SAFE_FILENAME = /^[A-Za-z0-9._+-]+$/;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const ALLOWED_MANIFEST_HOSTS = new Set([
  "github.com",
  "release-assets.githubusercontent.com",
  "objects.githubusercontent.com",
  "github-releases.githubusercontent.com",
]);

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
    if (!SAFE_FILENAME.test(name)) continue;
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

export function normalizeSha256(value: unknown): string | null {
  if (typeof value !== "string" || !SHA256_HEX.test(value)) return null;
  return value.toLowerCase();
}

export function extractAssetFilename(url: string): string | null {
  const segment = url.split("/").pop();
  if (!segment) return null;
  try {
    const decoded = decodeURIComponent(segment);
    return SAFE_FILENAME.test(decoded) ? decoded : null;
  } catch {
    return null;
  }
}

export function buildVerifyCommand(platform: DesktopPlatform, filename: string): string | null {
  if (!SAFE_FILENAME.test(filename)) return null;
  return platform === "windows"
    ? "Get-FileHash -Algorithm SHA256 " + filename
    : (platform === "macos" ? "shasum -a 256 " : "sha256sum ") + filename;
}

function parseManifestEntry(raw: unknown): ReleaseManifestEntry | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const entry = raw as Record<string, unknown>;
  const sha256 = normalizeSha256(entry.sha256);
  if (!sha256) return null;

  let filename: string | null = null;
  if (entry.filename !== undefined) {
    if (typeof entry.filename !== "string" || !SAFE_FILENAME.test(entry.filename)) return null;
    filename = entry.filename;
  }

  let url: string | null = null;
  if (entry.url !== undefined) {
    if (typeof entry.url !== "string" || !entry.url.startsWith(DOWNLOAD_PREFIX)) return null;
    url = entry.url;
  }

  return { sha256, filename, url };
}

/** Validates untrusted release manifest.json payloads and extracts verified SHA-256 digests. */
export function parseReleaseManifest(input: unknown, expectedVersion?: string): ReleaseManifestChecksums | null {
  if (!input || typeof input !== "object" || Array.isArray(input)) return null;
  const manifest = input as Record<string, unknown>;
  if (typeof manifest.version !== "string" || !SEMVER.test(manifest.version)) return null;
  if (expectedVersion !== undefined && manifest.version !== expectedVersion) return null;

  const cli = parseManifestEntry(manifest.cli);
  const app = parseManifestEntry(manifest.app);
  if (!cli && !app) return null;

  return { version: manifest.version, cli, app };
}

function entryMatchesAsset(entry: ReleaseManifestEntry, asset: DesktopAsset): boolean {
  if (entry.url !== null && entry.url !== asset.url) return false;
  if (entry.filename !== null && entry.filename !== extractAssetFilename(asset.url)) return false;
  return true;
}

/** Attaches validated manifest.json SHA-256 digests to matching release assets; fails safe on invalid input. */
export function applyReleaseManifest(downloads: DesktopDownloads, manifestInput: unknown): DesktopDownloads {
  const parsed = parseReleaseManifest(manifestInput, downloads.version);
  if (!parsed) return downloads;

  const cliPackage =
    downloads.cliPackage && parsed.cli && entryMatchesAsset(parsed.cli, downloads.cliPackage)
      ? { ...downloads.cliPackage, sha256: parsed.cli.sha256 }
      : downloads.cliPackage;

  const appEntry = parsed.app;
  const macosAssets = downloads.platforms.macos;
  const appArchives = macosAssets.filter((asset) => /\.app\.tar\.gz$/i.test(extractAssetFilename(asset.url) ?? ""));
  const macos = appEntry
    ? macosAssets.map((asset) => {
        if (appEntry.url !== null || appEntry.filename !== null) {
          return entryMatchesAsset(appEntry, asset) ? { ...asset, sha256: appEntry.sha256 } : asset;
        }
        if (appArchives.length === 1 && appArchives[0] === asset) {
          return { ...asset, sha256: appEntry.sha256 };
        }
        return asset;
      })
    : macosAssets;

  return {
    ...downloads,
    cliPackage,
    platforms: { ...downloads.platforms, macos },
  };
}

export async function fetchReleaseEvidence(manifestUrl: string, fetchImpl: typeof fetch = fetch) {
  if (!manifestUrl.startsWith(DOWNLOAD_PREFIX) ||
      !/^v[0-9]+\.[0-9]+\.[0-9]+\/(latest\.json|manifest\.json|[A-Za-z0-9._+-]+\.sig)$/.test(manifestUrl.slice(DOWNLOAD_PREFIX.length))) return null;
  try {
    let response = await fetchImpl(manifestUrl, {
      headers: { accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(4000),
      next: { revalidate: 300 },
    });
    if (REDIRECT_STATUSES.has(response.status)) {
      const location = response.headers.get("location");
      if (!location) return null;
      const target = new URL(location, manifestUrl);
      if (target.protocol !== "https:" || target.port || target.username || target.password || !ALLOWED_MANIFEST_HOSTS.has(target.hostname)) return null;
      response = await fetchImpl(target.toString(), {
        headers: { accept: "application/json" },
        redirect: "error",
        signal: AbortSignal.timeout(4000),
        next: { revalidate: 300 },
      });
    }
    if (!response.ok || Number(response.headers.get("content-length")) > 65536) return null;
    const bytes = new Uint8Array(await response.arrayBuffer());
    return bytes.length <= 65536 ? bytes : null;
  } catch {
    return null;
  }
}

export async function fetchReleaseManifest(manifestUrl: string, fetchImpl: typeof fetch = fetch): Promise<unknown> {
  if (!manifestUrl.endsWith("/manifest.json")) return null;
  const bytes = await fetchReleaseEvidence(manifestUrl, fetchImpl);
  try {
    return bytes ? JSON.parse(new TextDecoder().decode(bytes)) : null;
  } catch {
    return null;
  }
}

// Only advertise the documented paired archive. Matching metadata is a
// presentation check. The local installer must still authenticate every byte.
export function pairedDownloads(raw: unknown, manifest: unknown): DesktopDownloads | null {
  const listing = parseDesktopDownloads([raw]);
  if (!listing?.manifestUrl || !listing.cliPackage || !listing.cliSignatureUrl) return null;
  const checksums = parseReleaseManifest(manifest, listing.version);
  const facts = manifest as Record<string, unknown>;
  const repo = facts?.repository as Record<string, unknown> | undefined;
  if (!checksums?.app || !checksums.cli || facts.kind !== "phantom-paired-release" ||
      facts.channel !== "stable" || facts.platform !== "darwin-aarch64" ||
      facts.schemaVersion !== 2 || repo?.nameWithOwner !== "ashlrai/phantom") return null;

  const prefix = DOWNLOAD_PREFIX + "v" + listing.version + "/";
  const assets = (raw as { assets: Record<string, unknown>[] }).assets;
  function uploaded(name: string, sha256?: string) {
    return assets.filter(a => a?.name === name && a.state === "uploaded" &&
      a.browser_download_url === prefix + name && typeof a.size === "number" && a.size > 0 &&
      (!sha256 || a.digest === "sha256:" + sha256)).length === 1;
  }
  const app = "Phantom_" + listing.version + "_aarch64.app.tar.gz";
  const cli = "ashlr-phantom-" + listing.version + ".tgz";
  for (const [name, entry] of [[app, checksums.app], [cli, checksums.cli]] as const) {
    if (entry.filename !== name || entry.url !== prefix + name ||
        !uploaded(name, entry.sha256) || !uploaded(name + ".sig")) return null;
  }
  if (!uploaded("manifest.json") || !uploaded("manifest.json.sig") ||
      listing.cliSignatureUrl !== prefix + cli + ".sig" || listing.cliPackage.url !== prefix + cli) return null;
  const paired = applyReleaseManifest(listing, manifest);
  const macos = paired.platforms.macos.filter(asset => asset.url === prefix + app);
  if (!macos[0]?.sha256 || !paired.cliPackage?.sha256) return null;
  return {
    ...paired,
    platforms: { macos, windows: [], linux: [] },
    appSignatureUrl: prefix + app + ".sig",
    manifestSignatureUrl: prefix + "manifest.json.sig",
  };
}
