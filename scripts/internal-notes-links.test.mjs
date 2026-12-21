import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const notesPath = fileURLToPath(new URL('../docs/internal/notes.md', import.meta.url));
const quickstartPath = fileURLToPath(new URL('../docs/quickstart.md', import.meta.url));

function localFileLinks(markdown) {
  // Inline links and reference definitions can use angle brackets or a title.
  const links = markdown.matchAll(/(?:\[[^\]\n]*\]\(\s*|^ {0,3}\[[^\]\n]+\]:[ \t]*)(?:<([^>\n]+)>|([^\s()<>]+))/gm);
  return [...links]
    .map((match) => match[1] ?? match[2])
    .filter((target) => !/^(?:[a-z][a-z\d+.-]*:|\/|#|\?)/i.test(target));
}

function missingLocalLinks(markdown, documentPath) {
  return localFileLinks(markdown).filter((target) => {
    const file = decodeURIComponent(target.split(/[?#]/, 1)[0]);
    return !existsSync(resolve(dirname(documentPath), file));
  });
}

test('internal notes: every relative Markdown file link resolves from the document directory', () => {
  const markdown = readFileSync(notesPath, 'utf8');
  assert.ok(localFileLinks(markdown).length > 0, 'internal notes must contain local file links');
  assert.deepEqual(missingLocalLinks(markdown, notesPath), [], 'missing links in docs/internal/notes.md');
});

test('landing-page quickstart: every relative Markdown file link resolves from the document directory', () => {
  const markdown = readFileSync(quickstartPath, 'utf8');
  assert.ok(localFileLinks(markdown).length > 0, 'quickstart must contain local file links');
  assert.deepEqual(missingLocalLinks(markdown, quickstartPath), [], 'missing links in docs/quickstart.md');
});

test('local link check reports missing targets and ignores external and same-page links', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'internal-notes-links-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, 'docs/internal'), { recursive: true });
  writeFileSync(join(root, 'docs/internal/notes.md'), '');
  writeFileSync(join(root, 'docs/migration.md'), '');
  writeFileSync(join(root, 'source file.rs'), '');

  const markdown = [
    '[self](notes.md)',
    '[migration](../migration.md#background)',
    '[source](<../../source file.rs> "CLI")',
    '[encoded](notes%2Emd?view=source#heading)',
    '[reference]: notes.md "Internal notes"',
    '[external](https://example.invalid/missing.md)',
    '[network](//example.invalid/missing.md)',
    '[email](mailto:example@example.invalid)',
    '[anchor](#heading)',
    '[broken](missing.md)',
    '[wrong base](docs/internal/notes.md)',
    '[broken reference]: ../missing.md',
  ].join('\n');

  assert.deepEqual(localFileLinks(markdown), [
    'notes.md',
    '../migration.md#background',
    '../../source file.rs',
    'notes%2Emd?view=source#heading',
    'notes.md',
    'missing.md',
    'docs/internal/notes.md',
    '../missing.md',
  ]);
  assert.deepEqual(missingLocalLinks(markdown, join(root, 'docs/internal/notes.md')), [
    'missing.md',
    'docs/internal/notes.md',
    '../missing.md',
  ]);
});
