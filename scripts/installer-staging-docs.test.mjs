import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import test from 'node:test';

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const installers = ['scripts/install.sh', 'apps/web/public/install.sh'];
const doc = read('docs/installer-staging.md');
const quickstart = read('apps/web/src/components/landing/QuickStart.tsx');

test('both installer copies still stage, lock, and clean up as documented', () => {
  for (const file of installers) {
    assert.ok(doc.includes(`](../${file})`), `page must link ${file}`);
    const source = read(file);
    for (const fragment of [
      'umask 077',
      'INSTALL_DIR="${PHANTOM_INSTALL_DIR:-$HOME/.phantom-secrets/bin}"',
      '[[ "$value" =~ ^[A-Za-z0-9_./\\ -]+$ ]]',
      'install_parent="$(dirname "$INSTALL_DIR")"',
      'install_name="$(basename "$INSTALL_DIR")"',
      'install_parent="$(cd "$install_parent" && pwd -P)"',
      'local wait_seconds="${PHANTOM_INSTALL_LOCK_WAIT_SECONDS:-30}"',
      'local stale_seconds="${PHANTOM_INSTALL_LOCK_STALE_SECONDS:-300}"',
      'lock_path="$install_parent/.${install_name}.install.lock"',
      'stale_path="$install_parent/.${install_name}.install.lock.stale.${lock_token}"',
      'stage_root="$(mktemp -d "$install_parent/.${install_name}.install.XXXXXX")"',
      'die "could not create a private staging directory in $install_parent"',
      'chmod 700 "$stage_root" || die "could not secure the staging directory"',
      'download_dir="$stage_root/download"',
      'candidate_dir="$stage_root/candidate"',
      'mkdir -m 700 "$download_dir" "$candidate_dir"',
      'die "could not create staging directories"',
      'tar --no-same-owner -xzf',
      'backup_path="$install_parent/.${install_name}.backup.${stage_root##*.}"',
      'mv "$backup_path" "$stage_root/previous-live"',
      'mv "$INSTALL_DIR" "$stage_root/failed-live" 2>/dev/null || true',
      'mv "$backup_path" "$INSTALL_DIR" 2>/dev/null || true',
      'rm -rf -- "$stage_root"',
      "trap 'exit 129' HUP",
      "trap 'exit 130' INT",
      "trap 'exit 143' TERM",
      'rc_parent="$(cd "$rc_parent" && pwd -P)"',
      'mktemp "$rc_parent/.phantom-path.before.XXXXXX"',
      'mktemp "$rc_parent/.phantom-path.candidate.XXXXXX"',
    ]) assert.ok(source.includes(fragment), `${file}: review the page, installer changed ${fragment}`);
  }
});

test('the page covers the stage path, its siblings, and the failure diagnostics', () => {
  for (const fragment of [
    '<install_parent>/.<install_name>.install.XXXXXX',
    '$HOME/.phantom-secrets/.bin.install.XXXXXX',
    '/opt/phantom/.tools.install.XXXXXX',
    'PHANTOM_INSTALL_DIR', 'dirname', 'basename', 'pwd -P', 'TMPDIR',
    'stage_root', 'download', 'candidate', 'mode 700', 'umask 077',
    '.<install_name>.install.lock', '.install.lock.stale.<lock-token>',
    '.<install_name>.backup.<stage-suffix>',
    'PHANTOM_INSTALL_LOCK_WAIT_SECONDS', 'PHANTOM_INSTALL_LOCK_STALE_SECONDS',
    '.phantom-path.before.XXXXXX', '.phantom-path.candidate.XXXXXX',
    'previous-live', 'failed-live', 'tar --no-same-owner',
    'could not create a private staging directory in',
    'could not secure the staging directory',
    'could not create staging directories',
    '129, 130, and 143',
    '](installer-copies.md#source-map)', '](installer-path-update-steps.md)',
  ]) assert.ok(doc.includes(fragment), `page must cover ${fragment}`);
});

test('the landing command section matches the displayed commands', () => {
  const pairs = [
    ['${TMPDIR:-/tmp}', /\\\$\{TMPDIR:-\/tmp\}\/phantom-install\.XXXXXX/g, 2],
    ['$env:TEMP', /Join-Path \$env:TEMP \('phantom-install-\$\{PUBLIC_RELEASE_TAG\}-\{0\}\.ps1'/g, 1],
  ];
  for (const [term, pattern, count] of pairs) {
    assert.ok(doc.includes(term), `page must cover ${term}`);
    assert.equal([...quickstart.matchAll(pattern)].length, count, `review the page for ${term}`);
  }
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

test('this is the only page describing installer staging and temporary paths', () => {
  // The stage-parent, directory-reference, prefix, prefixes, review, error-map,
  // temporary-paths, and temp-environment pages restated this one and drifted
  // apart; keep one source of truth.
  const pages = readdirSync(new URL('../docs/', import.meta.url))
    .filter((name) => /^installer-(stag|temp)/.test(name));
  assert.deepEqual(pages, ['installer-staging.md']);
  assert.match(read('docs/README.md'), /\]\(installer-staging\.md\)/);
});
