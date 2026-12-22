import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { loadSources } from './freshness/sources.mjs';
import { approvedDifferences, repositoryCopy, webCopy } from './lib/installer-copy-differences.mjs';

// docs/installer-copies.md is the one page about the two checked-in Unix
// installer copies. These tests keep its commands, source map, templates and
// stated difference true to scripts/install.sh and apps/web/public/install.sh.

const root = fileURLToPath(new URL('..', import.meta.url));
const read = (path) => readFileSync(join(root, path), 'utf8');
const page = 'installer-copies.md';
const doc = read(`docs/${page}`);
const paths = [repositoryCopy, webCopy];
const [repository, web] = paths.map(read);
const shellBlocks = [...doc.matchAll(/```sh\n([\s\S]*?)\n\s*```/g)].map((match) => match[1]);
const block = (start) => shellBlocks.find((command) => command.trimStart().startsWith(start));
const sh = (command, cwd) => {
  const result = spawnSync('/bin/sh', ['-c', command], { cwd, encoding: 'utf8' });
  assert.ifError(result.error);
  return result;
};

// A scratch tree holding only the two installer paths, for running the
// documented commands against missing, matching and differing files.
function scratch(t) {
  const directory = mkdtempSync(join(tmpdir(), 'phantom-installer-copies-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  for (const path of paths) mkdirSync(dirname(join(directory, path)), { recursive: true });
  return {
    directory,
    write: (contents) => paths.forEach((path, index) => writeFileSync(join(directory, path), contents[index])),
  };
}

test('the page links both copies and is the only page about them', () => {
  for (const path of paths) assert.ok(doc.includes(`](../${path})`), `page must link ${path}`);
  // The comparison, maintenance, source-map and sync pages restated each other
  // and named different check commands; keep one source of truth.
  const pages = readdirSync(join(root, 'docs')).filter((name) => /^installer-cop/.test(name));
  assert.deepEqual(pages, [page]);
  assert.match(read('docs/README.md'), /\]\(installer-copies\.md\)/);
});

test('the copies differ only in the release tag, as the page states', () => {
  const { tag: sourceTag, publicRelease } = loadSources(root);
  const tagLine = (tag) => `CANDIDATE_TAG="${tag}"`;
  assert.ok(doc.includes('The copies differ in one line, `CANDIDATE_TAG`.'));
  assert.ok(doc.includes('](../apps/web/src/lib/public-release.ts)'));
  assert.ok(doc.includes('](../scripts/lib/installer-copy-differences.mjs)'));
  assert.equal(repository.split(tagLine(sourceTag)).length, 2, 'repository copy must pin the workspace version once');
  assert.equal(web.split(tagLine(publicRelease.tag)).length, 2, 'web copy must pin the public release once');
  assert.equal(
    repository.replace(tagLine(sourceTag), tagLine(publicRelease.tag)), web,
    'Review the copies and update docs/installer-copies.md for installer drift',
  );
  // The page names the recorded difference; that record must be this one line.
  assert.deepEqual(
    approvedDifferences.map(({ minus, plus }) => [minus, plus]),
    sourceTag === publicRelease.tag ? [] : [[[tagLine(sourceTag)], [tagLine(publicRelease.tag)]]],
  );
});

test('the documented cmp command reports matching, differing and failed comparisons', (t) => {
  const command = block('cmp -s');
  assert.ok(command, 'The page must include the cmp comparison');
  const matches = repository === web;
  assert.equal(sh(command, root).stdout.trim(), `Installer copies ${matches ? 'match' : 'differ'}`);

  const { directory, write } = scratch(t);
  const missing = sh(command, directory);
  assert.notEqual(missing.status, 0);
  assert.match(missing.stderr, /Comparison failed/);

  write(['same\n', 'same\n']);
  const equal = sh(command, directory);
  assert.equal(equal.status, 0);
  assert.equal(equal.stdout.trim(), 'Installer copies match');

  write(['same\n', 'different\n']);
  const different = sh(command, directory);
  assert.equal(different.status, 0);
  assert.equal(different.stdout.trim(), 'Installer copies differ');
});

test('the documented diff command exits 0, 1 and above 1 as the page states', (t) => {
  const command = block('diff -u');
  assert.ok(command, 'The page must include the diff comparison');
  assert.ok(doc.includes('exits 0 when the files match, 1 when they differ, and greater than 1'));
  assert.equal(sh(command, root).status, repository === web ? 0 : 1);

  const { directory, write } = scratch(t);
  assert.ok(sh(command, directory).status > 1);

  write(['same\n', 'same\n']);
  assert.equal(sh(command, directory).status, 0);

  write(['same\n', 'different\n']);
  const different = sh(command, directory);
  assert.equal(different.status, 1);
  // Repository copy on the minus side, web copy on the plus side.
  assert.match(different.stdout, /-same\n\+different/);
});

const rows = [
  ['Initial staging and lock state', 'stage_root=""', 'lock_heartbeat_pid=""'],
  ['Lock release, rollback, stage cleanup, and traps', 'release_install_lock() {', "trap 'exit 143' TERM"],
  ['Lock acquisition and stale-lock handling', 'acquire_install_lock() {', '}'],
  ['PATH startup-file update function', 'add_to_user_path() {', '}'],
  ['Destination validation and lock acquisition', 'install_parent=', 'acquire_install_lock'],
  ['Create private stage, download and candidate directories', 'stage_root=', 'could not create staging directories'],
  ['Download, verify, extract, and prepare candidate', 'tag=', 'say "archive identity verified"'],
  ['Backup, promote, and validate live installation', 'backup_path=', 'say "installed to $INSTALL_DIR"'],
  ['PATH check and update call', 'if ! printf', 'fi'],
];

test('source map line links identify the same sections in both copies', () => {
  const sources = [repository, web].map((source) => source.split('\n'));
  const mapped = doc.split('\n').filter((line) => /install\.sh#L\d/.test(line));
  assert.equal(mapped.length, rows.length, 'every line-linked row must be pinned to its code here');
  for (const [purpose, first, last] of rows) {
    const line = mapped.find((item) => item.startsWith(`| ${purpose} |`));
    assert.ok(line, `Missing map row: ${purpose}`);
    const links = [...line.matchAll(/\]\(\.\.\/([^#]+)#L(\d+)-L(\d+)\)/g)];
    assert.deepEqual(links.map((link) => link[1]), paths, `Expected one link per copy in ${purpose}`);
    for (const [index, [, path, from, to]] of links.entries()) {
      const start = Number(from);
      const end = Number(to);
      assert.ok(line.includes(`[lines ${start}–${end}](../${path}#`), `${purpose}: label must match the link`);
      assert.ok(start > 0 && end >= start && end <= sources[index].length);
      const lines = sources[index].slice(start - 1, end);
      assert.ok(lines[0].includes(first), `${purpose} starts at the wrong line in ${path}`);
      assert.ok(lines.at(-1).includes(last), `${purpose} ends at the wrong line in ${path}`);
    }
  }
});

test('only this page cites installer line numbers', () => {
  // The rows above pin each link to its code; other docs link here instead,
  // because unpinned line links drift silently when either installer changes.
  const offenders = readdirSync(join(root, 'docs'))
    .filter((name) => name.endsWith('.md') && name !== page)
    .filter((name) => /install\.sh#L\d/.test(read(`docs/${name}`)));
  assert.deepEqual(offenders, [], `Link installer sections to ${page}`);
});

test('the page records the staging and PATH temporary templates from both copies', () => {
  const blocks = [...doc.matchAll(/```text\n([\s\S]*?)\n\s*```/g)].map((match) => match[1]);
  assert.equal(blocks.length, 2, 'expected staging and PATH template blocks');
  const documented = blocks.flatMap((text) => text.split('\n').map((line) => line.trim()));
  assert.equal(documented.length, 3, 'expected one staging and two PATH templates');
  for (const [index, source] of [repository, web].entries()) {
    const templates = [...source.matchAll(/mktemp(?: -d)? "(\$(?:install_parent|rc_parent)\/[^"\n]+)"/g)]
      .map((match) => match[1]);
    assert.deepEqual(templates.sort(), [...documented].sort(), `review ${paths[index]} and the page`);
  }
});

test('the documented check command runs this suite and names existing suites', () => {
  const command = block('node --test');
  assert.ok(command, 'The page must include the check command');
  const [, , ...targets] = command.trim().split(/\s+/);
  const suites = readdirSync(join(root, 'scripts')).map((name) => `scripts/${name}`);
  const selected = targets.flatMap((target) => {
    if (!target.includes('*')) return existsSync(join(root, target)) ? [target] : assert.fail(`${target} does not exist`);
    const [prefix, suffix] = target.split('*');
    const found = suites.filter((name) => name.startsWith(prefix) && name.endsWith(suffix));
    assert.ok(found.length, `${target} matches no suite`);
    return found;
  });
  assert.ok(selected.includes('scripts/installer-copy-docs.test.mjs'));
  assert.ok(selected.includes('scripts/installers.test.js'));
  // CI lists suites by name; every copy check the page's glob selects must be there.
  const ci = read('.github/workflows/ci.yml');
  for (const suite of selected.filter((name) => name.startsWith('scripts/installer-copy-'))) {
    assert.ok(ci.includes(`\n          ${suite}\n`), `ci.yml must run ${suite}`);
  }
});
