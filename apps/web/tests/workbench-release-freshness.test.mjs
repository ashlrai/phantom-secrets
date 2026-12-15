import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { fetchWorkbenchRelease } from '../src/lib/workbench-release-contract.mjs';

const npmUrl = 'https://registry.npmjs.org/@ashlr%2Fphantom/latest';
const githubUrl = (version) => `https://api.github.com/repos/ashlrai/phantom/releases/tags/v${version}`;

function channels(version) {
  const releaseUrl = `https://github.com/ashlrai/phantom/releases/tag/v${version}`;
  const assetUrl = `https://github.com/ashlrai/phantom/releases/download/v${version}/Phantom_${version}_aarch64.app.tar.gz`;
  return {
    releaseUrl, assetUrl,
    npm: { name: '@ashlr/phantom', version },
    github: {
      tag_name: `v${version}`, html_url: releaseUrl, draft: false, prerelease: false,
      published_at: '2026-12-14T06:15:04Z',
      assets: [{ state: 'uploaded', browser_download_url: assetUrl }],
    },
  };
}

function fetchChannels(npm, github, version = npm?.version) {
  return async (url, init) => {
    assert.ok(url === npmUrl || url === githubUrl(version), url);
    assert.equal(init.redirect, 'error');
    assert.ok(init.signal instanceof AbortSignal);
    const value = url === npmUrl ? npm : github;
    if (value instanceof Error) throw value;
    return value instanceof Response ? value : Response.json(value);
  };
}

test('each new lookup observes the matching stable npm and GitHub releases', async () => {
  for (const version of ['4.0.0', '4.0.1']) {
    const { npm, github, releaseUrl, assetUrl } = channels(version);
    assert.deepEqual(await fetchWorkbenchRelease(fetchChannels(npm, github)), {
      version, releaseUrl, macDownloadUrl: assetUrl,
      registryUrl: `https://www.npmjs.com/package/@ashlr/phantom/v/${version}`,
      installCommand: `npm install -g @ashlr/phantom@${version}`,
      publishedAt: '2026-12-14T06:15:04.000Z',
    });
  }
});

test('a newer GitHub release than npm does not hide the npm-published version', async () => {
  const { npm } = channels('4.0.1');
  const { github } = channels('4.0.1');
  const seen = [];
  const release = await fetchWorkbenchRelease(async (url, init) => {
    seen.push(url);
    return fetchChannels(npm, github)(url, init);
  });
  assert.equal(release.version, '4.0.1');
  assert.deepEqual(seen, [npmUrl, githubUrl('4.0.1')]);
});

test('outages, malformed data and inconsistent channels omit the release', async () => {
  const { npm, github } = channels('4.0.1');
  for (const [registry, release] of [
    [npm, { ...github, tag_name: 'v4.0.0' }],
    [{ ...npm, name: '@ashlr/hub' }, github],
    [{ ...npm, version: '4.0.1-beta.1' }, { ...github, tag_name: 'v4.0.1-beta.1' }],
    [{ ...npm, version: '4.00.1' }, github],
    [npm, { ...github, draft: true }],
    [npm, { ...github, prerelease: true }],
    [npm, { ...github, published_at: 'invalid' }],
    [npm, { ...github, html_url: 'https://example.com/wrong-release' }],
    [new Response('', { status: 503 }), github],
    [npm, new Response('', { status: 403 })],
    [npm, new Response('not JSON')],
    [npm, new Error('timeout')],
  ]) {
    assert.equal(await fetchWorkbenchRelease(fetchChannels(registry, release)), null);
  }
});

test('unpublished, foreign and version-mismatched desktop links are omitted', async () => {
  const { npm, github, assetUrl } = channels('4.0.1');
  const badAssets = [
    { state: 'uploaded', browser_download_url: assetUrl.replaceAll('4.0.1', '4.0.0') },
    { state: 'uploaded', browser_download_url: assetUrl.replace('github.com/', 'github.com.example/') },
    { state: 'uploaded', browser_download_url: `${assetUrl}.sig` },
    { state: 'new', browser_download_url: assetUrl },
    null,
  ];
  const release = await fetchWorkbenchRelease(fetchChannels(npm, { ...github, assets: badAssets }));
  assert.equal(release.version, '4.0.1');
  assert.equal(release.macDownloadUrl, null);
});

test('public version surfaces and their upstream data revalidate every five minutes', () => {
  for (const path of ['app/page.tsx', 'app/docs/page.tsx', 'app/docs/manifest.json/route.ts']) {
    const source = readFileSync(new URL(`../src/${path}`, import.meta.url), 'utf8');
    assert.match(source, /export const revalidate = 300;/, path);
    assert.match(source, /await getWorkbenchRelease\(\)/, path);
  }
  const loader = readFileSync(new URL('../src/lib/workbench-release.ts', import.meta.url), 'utf8');
  assert.match(loader, /next: \{ revalidate: 300 \}/);
});
