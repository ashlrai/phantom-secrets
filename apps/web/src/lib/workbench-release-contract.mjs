/** A presentation record, never permission to install, publish or execute. */
/** @typedef {{v:1, product:'workbench', repository:'ashlrai/phantom', packageName:'@ashlr/phantom', version:string, sourceSha:string, publishedAt:string, observedAt:string, releaseUrl:string, registryUrl:string, installCommand:string, macDownloadUrl:string|null, factsDigest:string}} PublicWorkbenchRelease */
const keys = ['v', 'product', 'repository', 'packageName', 'version', 'sourceSha', 'publishedAt', 'observedAt', 'releaseUrl', 'registryUrl', 'installCommand', 'macDownloadUrl', 'factsDigest'].sort();
const repositoryUrl = 'https://github.com/ashlrai/phantom';
const registryUrl = 'https://www.npmjs.com/package/@ashlr/phantom';
export const WORKBENCH_INSTALL = 'npm install -g @ashlr/phantom';

/** @param {unknown} value @returns {value is string} */
function stableVersion(value) {
  return typeof value === 'string' && /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(value);
}

/** @param {string} version */
function releaseLinks(version) {
  const macBase = `${repositoryUrl}/releases/download/v${version}/Phantom_${version}_aarch64`;
  return {
    releaseUrl: `${repositoryUrl}/releases/tag/v${version}`,
    registryUrl: `${registryUrl}/v/${version}`,
    installCommand: `${WORKBENCH_INSTALL}@${version}`,
    macDownloads: [`${macBase}.app.tar.gz`, `${macBase}.dmg`],
  };
}

/** Invalid or missing records produce no version/publication claims. @param {unknown} input @returns {PublicWorkbenchRelease|null} */
export function parseWorkbenchRelease(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  const value = /** @type {Record<string,unknown>} */ (input);
  if (Object.keys(value).sort().join(',') !== keys.join(',') || value.v !== 1 || value.product !== 'workbench' ||
      value.repository !== 'ashlrai/phantom' || value.packageName !== '@ashlr/phantom' ||
      !stableVersion(value.version) ||
      typeof value.sourceSha !== 'string' || !/^[a-f0-9]{40}$/.test(value.sourceSha) ||
      typeof value.factsDigest !== 'string' || !/^[a-f0-9]{64}$/.test(value.factsDigest)) return null;
  for (const key of ['publishedAt', 'observedAt']) {
    if (typeof value[key] !== 'string' || !Number.isFinite(Date.parse(value[key])) || new Date(value[key]).toISOString() !== value[key]) return null;
  }
  if (Date.parse(String(value.publishedAt)) > Date.parse(String(value.observedAt))) return null;
  const links = releaseLinks(value.version);
  if (value.releaseUrl !== links.releaseUrl || value.registryUrl !== links.registryUrl ||
      value.installCommand !== links.installCommand ||
      (value.macDownloadUrl !== null && !links.macDownloads.some(url => value.macDownloadUrl === url))) return null;
  return /** @type {PublicWorkbenchRelease} */ (input);
}

const npmLatest = 'https://registry.npmjs.org/@ashlr%2Fphantom/latest';
const githubTag = (/** @type {string} */ version) => `https://api.github.com/repos/ashlrai/phantom/releases/tags/v${version}`;

/** @param {typeof fetch} fetchRelease @param {string} url */
async function readChannel(fetchRelease, url) {
  try {
    const response = await fetchRelease(url, {
      headers: { accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(2500),
    });
    if (response.ok) return await response.json();
  } catch {
    // A temporarily unavailable channel must never select a bundled version.
  }
  return null;
}

/** @param {typeof fetch} fetchRelease */
export async function fetchWorkbenchRelease(fetchRelease) {
  // npm is the version authority. GitHub is looked up by that exact tag, never via
  // /releases/latest: a newer GitHub release whose npm publish has not landed
  // (or the reverse) would otherwise disagree and drop every version claim.
  const npm = await readChannel(fetchRelease, npmLatest);
  const version = npm?.version;
  if (npm?.name !== '@ashlr/phantom' || !stableVersion(version)) return null;
  const github = await readChannel(fetchRelease, githubTag(version));
  if (github?.tag_name !== `v${version}` || github.draft !== false || github.prerelease !== false) return null;

  const { macDownloads, ...links } = releaseLinks(version);
  if (github.html_url !== links.releaseUrl || typeof github.published_at !== 'string' ||
      !Number.isFinite(Date.parse(github.published_at))) return null;

  const assets = Array.isArray(github.assets) ? github.assets : [];
  const macDownloadUrl = macDownloads.find(url => assets.some(asset =>
    asset?.state === 'uploaded' && asset.browser_download_url === url)) ?? null;

  return { version, ...links, publishedAt: new Date(github.published_at).toISOString(), macDownloadUrl };
}
