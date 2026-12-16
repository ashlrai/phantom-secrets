import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const doc = read('docs/installer-temp-environment.md');
const pathReference = read('docs/installer-path-update-reference.md');
const installer = read('scripts/install.sh');
const quickstart = read('apps/web/src/components/landing/QuickStart.tsx');

test('documented temporary locations remain tied to their source templates', () => {
  const pairs = [
    ['${TMPDIR:-/tmp}', /\\\$\{TMPDIR:-\/tmp\}\/phantom-install\.XXXXXX/g, quickstart, 2],
    ['$env:TEMP', /Join-Path \$env:TEMP \('phantom-install-\$\{PUBLIC_RELEASE_TAG\}-\{0\}\.ps1'/g, quickstart, 1],
    ['PHANTOM_INSTALL_DIR', /INSTALL_DIR="\$\{PHANTOM_INSTALL_DIR:-\$HOME\/\.phantom-secrets\/bin\}"/g, installer, 1],
    ['.<install-name>.install.XXXXXX', /mktemp -d "\$install_parent\/\.\$\{install_name\}\.install\.XXXXXX"/g, installer, 1],
    ['.<install-name>.backup.<stage-suffix>', /backup_path="\$install_parent\/\.\$\{install_name\}\.backup\.\$\{stage_root##\*\.\}"/g, installer, 1],
    ['.<install-name>.install.lock', /lock_path="\$install_parent\/\.\$\{install_name\}\.install\.lock"/g, installer, 1],
    ['.phantom-path.before.XXXXXX', /mktemp "\$rc_parent\/\.phantom-path\.before\.XXXXXX"/g, installer, 1],
    ['.phantom-path.candidate.XXXXXX', /mktemp "\$rc_parent\/\.phantom-path\.candidate\.XXXXXX"/g, installer, 1],
  ];
  for (const [term, sourcePattern, source, count] of pairs) {
    assert.ok(doc.includes(term), `document must cover ${term}`);
    assert.equal([...source.matchAll(sourcePattern)].length, count, `review documentation for ${term}`);
  }
});

test('PATH update reference identifies both temporary siblings and their source', () => {
  assert.match(read('docs/README.md'), /\]\(installer-path-update-reference\.md\)/);
  for (const name of ['before', 'candidate']) {
    assert.ok(pathReference.includes(`.phantom-path.${name}.XXXXXX`));
    assert.ok(installer.includes(`mktemp "$rc_parent/.phantom-path.${name}.XXXXXX"`));
  }
  assert.match(pathReference, /exit trap/);
  // Installer line numbers live only in the test-checked source map.
  assert.ok((pathReference.match(/\]\(installer-copy-source-map\.md\)/g) ?? []).length >= 4);
});

test('source citations point at the cited code', () => {
  assert.match(read('docs/README.md'), /\]\(installer-temp-environment\.md\)/);
  assert.match(doc, /\]\(\.\.\/scripts\/install\.sh\)/);
  assert.match(doc, /\]\(installer-copy-source-map\.md\)/);
  const links = [...doc.matchAll(/\[([^\]]+)\]\(\.\.\/([^()#]+)#L(\d+)-L(\d+)\)/g)];
  // Each QuickStart citation covers exactly one platform's command array.
  assert.deepEqual(links.map(([, label, path]) => [label, path]), [
    ['macOS', 'apps/web/src/components/landing/QuickStart.tsx'],
    ['Linux', 'apps/web/src/components/landing/QuickStart.tsx'],
    ['Windows command', 'apps/web/src/components/landing/QuickStart.tsx'],
  ]);
  const lines = quickstart.split('\n');
  for (const [, label, , first, last] of links) {
    const platform = label.replace(/ command$/, '');
    assert.ok(lines[+first - 1].trim() === 'command: [', `${label} citation must start at its command array`);
    assert.ok(lines[+last].trim().startsWith('].join('), `${label} citation must end at its command array`);
    const block = lines.slice(Math.max(0, +first - 12), +first).join('\n');
    assert.ok(block.includes(`name: "${platform}"`), `${label} citation must sit in the ${platform} entry`);
  }
});
