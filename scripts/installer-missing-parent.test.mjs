import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';

const repo = resolve(import.meta.dirname, '..');
for (const [label, installer] of [
  ['repository', join(repo, 'scripts/install.sh')],
  ['public', join(repo, 'apps/web/public/install.sh')],
]) {
  test(`${label} installer reports install parent creation failure before downloading`, (t) => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'phantom-parent-mkdir-failure-')));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const home = join(root, 'home');
    const shims = join(root, 'shims');
    const parent = join(root, 'new parent', 'nested');
    const install = join(parent, 'bin');
    const mkdirLog = join(root, 'mkdir-attempt');
    const curlLog = join(root, 'curl-attempt');
    mkdirSync(home);
    mkdirSync(shims);

    // Inject the failure only for the install parent, independent of filesystem
    // permissions or the privileges of the test runner.
    writeFileSync(join(shims, 'mkdir'), `#!/bin/sh
if [ "$#" -eq 2 ] && [ "$1" = -p ] && [ "$2" = "$PHANTOM_TEST_INSTALL_PARENT" ]; then
  printf '%s\\n' "$2" > "$PHANTOM_TEST_MKDIR_LOG"
  printf 'mkdir: cannot create directory "%s": Permission denied\\n' "$2" >&2
  exit 1
fi
exec /bin/mkdir "$@"
`, { mode: 0o755 });
    writeFileSync(join(shims, 'curl'), `#!/bin/sh
: > "$PHANTOM_TEST_CURL_LOG"
exit 22
`, { mode: 0o755 });

    const result = spawnSync('/bin/bash', [installer], {
      encoding: 'utf8', timeout: 30000,
      env: {
        HOME: home, SHELL: '/bin/bash', PATH: `${shims}:${process.env.PATH}`,
        PHANTOM_INSTALL_DIR: install, PHANTOM_TEST_INSTALL_PARENT: parent,
        PHANTOM_TEST_MKDIR_LOG: mkdirLog, PHANTOM_TEST_CURL_LOG: curlLog,
      },
    });

    assert.ifError(result.error);
    assert.equal(readFileSync(mkdirLog, 'utf8'), `${parent}\n`, 'the intended failure was injected');
    assert.equal(result.status, 1, 'parent creation failure must fail the installation');
    assert.ok(result.stderr.includes(`mkdir: cannot create directory "${parent}": Permission denied`),
      'the error must identify the failing directory and reason');
    assert.equal(existsSync(curlLog), false, 'parent creation failure must precede any download');
    assert.doesNotMatch(result.stdout, /downloading|installed to/);
    assert.deepEqual(readdirSync(root).sort(), ['home', 'mkdir-attempt', 'shims']);
    assert.deepEqual(readdirSync(home), [], 'HOME must contain no leftover files');
  });

  test(`${label} installer cleans staging after download failure with a nonexistent install parent`, (t) => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'phantom-missing-parent-')));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const home = join(root, 'home');
    const shims = join(root, 'shims');
    const parent = join(root, 'new parent', 'nested');
    const install = join(parent, 'bin');
    const log = join(root, 'download-path');
    mkdirSync(home);
    mkdirSync(shims);
    writeFileSync(join(shims, 'curl'), `#!/bin/sh
case "$*" in *--help*) exit 0 ;; esac
while [ "$#" -gt 0 ]; do
  if [ "$1" = --output ]; then
    [ -d "$(dirname "$2")" ] || exit 99
    printf '%s\\n' "$2" > "$PHANTOM_TEST_CURL_LOG"
    printf 'partial download' > "$2"
    break
  fi
  shift
done
printf 'curl: simulated download failure\\n' >&2
exit 22
`);
    chmodSync(join(shims, 'curl'), 0o755);
    assert.equal(existsSync(parent), false, 'parent starts absent');
    const result = spawnSync('/bin/bash', [installer], {
      encoding: 'utf8', timeout: 30000,
      env: { HOME: home, SHELL: '/bin/bash', PATH: `${shims}:${process.env.PATH}`,
        PHANTOM_INSTALL_DIR: install, PHANTOM_TEST_CURL_LOG: log },
    });
    assert.ifError(result.error);
    assert.notEqual(result.status, 0, 'download failure must fail the installation');
    assert.match(result.stderr, /simulated download failure/);
    assert.doesNotMatch(result.stdout, /installed to/);
    const stage = dirname(dirname(readFileSync(log, 'utf8').trim()));
    assert.equal(dirname(stage), parent, 'download was staged in the newly created parent');
    assert.match(stage, /\.bin\.install\.[A-Za-z0-9]{6}$/);
    assert.equal(existsSync(stage), false, 'populated staging directory was removed');
    assert.equal(existsSync(install), false, 'failed install was not promoted');
    assert.deepEqual(readdirSync(parent), [], 'no staging or lock remains');
  });
}
