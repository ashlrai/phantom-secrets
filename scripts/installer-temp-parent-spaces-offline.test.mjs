import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import { createStagingFixture } from './lib/installer-staging-fixture.mjs';

const installer = resolve(import.meta.dirname, 'install.sh');

test('repository installer keeps a spaced temporary parent as one path and removes staging offline', (t) => {
  const { root, fixture, shims, archive } = createStagingFixture(t, 'phantom-temp-parent-spaces-');
  const home = join(root, 'home');
  const parent = join(root, 'temporary parent');
  const install = join(parent, 'bin');
  const mktempLog = join(root, 'mktemp.args');
  const createdLog = join(root, 'mktemp.created');
  const tarLog = join(root, 'tar.args');
  const curlLog = join(root, 'curl.called');
  mkdirSync(home);
  mkdirSync(install, { recursive: true });
  writeFileSync(join(install, 'old-install'), 'previous');

  writeFileSync(join(shims, 'mktemp'), `#!/bin/sh
printf '%s\\0' "$@" > ${JSON.stringify(mktempLog)}
created="$(/usr/bin/mktemp "$@")" || exit $?
printf '%s\\n' "$created" > ${JSON.stringify(createdLog)}
printf '%s\\n' "$created"
`);
  writeFileSync(join(shims, 'tar'), `#!/bin/sh
if [ "$2" = '-xzf' ]; then printf '%s\\0' "$@" > ${JSON.stringify(tarLog)}; fi
exec /usr/bin/tar "$@"
`);
  writeFileSync(join(shims, 'curl'), `#!/bin/sh
: > ${JSON.stringify(curlLog)}
echo "unexpected network request" >&2
exit 99
`);
  for (const tool of ['mktemp', 'tar', 'curl']) chmodSync(join(shims, tool), 0o755);

  const result = spawnSync('/bin/bash', [installer], {
    cwd: root,
    encoding: 'utf8',
    timeout: 30000,
    env: {
      HOME: home,
      SHELL: '/bin/bash',
      PATH: `${shims}:${install}:/usr/bin:/bin`,
      PHANTOM_INSTALL_DIR: install,
      PHANTOM_TEST_ALLOW_INSTALLER_OVERRIDES: '1',
      PHANTOM_TEST_LOCAL_RELEASE_DIR: fixture,
      PHANTOM_TAG: 'v1.2.3',
    },
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /installed to /);
  assert.equal(existsSync(curlLog), false, 'offline fixtures satisfy the installer without curl');

  assert.deepEqual(readFileSync(mktempLog, 'utf8').split('\0').slice(0, -1), [
    '-d',
    join(parent, '.bin.install.XXXXXX'),
  ], 'mktemp receives the complete spaced temporary-parent template as one argument');

  const stage = readFileSync(createdLog, 'utf8').trim();
  assert.ok(stage.startsWith(join(parent, '.bin.install.')),
    'staging is created directly under the spaced temporary parent');
  assert.deepEqual(readFileSync(tarLog, 'utf8').split('\0').slice(0, -1), [
    '--no-same-owner',
    '-xzf',
    join(stage, 'download', archive),
    '-C',
    join(stage, 'candidate'),
  ], 'tar receives each spaced staging path as one argument');

  for (const name of ['phantom', 'phantom-mcp']) {
    assert.equal(readFileSync(join(install, name), 'utf8'), `#!/bin/sh\necho "${name} 1.2.3"\n`);
  }
  assert.equal(existsSync(join(install, 'old-install')), false, 'the previous install is replaced');
  assert.equal(existsSync(stage), false, 'the temporary staging directory is removed after success');
  assert.deepEqual(readdirSync(parent), ['bin'], 'the spaced temporary parent is cleaned back to the install dir only');
  assert.equal(existsSync(join(root, 'temporary')), false, 'no split-prefix directory is created beside the spaced parent');
});

for (const failExtraction of [false, true]) {
  test(`repository installer preserves spaced download and extraction arguments on ${failExtraction ? 'extraction failure' : 'success'}`, (t) => {
    const { root, fixture, shims, archive } = createStagingFixture(t, 'phantom-spaced-install-');
    const home = join(root, 'home directory');
    const parent = join(root, 'install parent');
    const install = join(parent, 'phantom bin');
    const curlLog = join(root, 'curl.jsonl');
    const tarLog = join(root, 'tar.args');
    const base = 'https://github.com/ashlrai/phantom-secrets/releases/download/v1.2.3/';
    mkdirSync(home);
    mkdirSync(install, { recursive: true });
    writeFileSync(join(install, 'old-install'), 'previous');

    // Exercise the regular download branch without permitting any network requests.
    writeFileSync(join(shims, 'curl'), `#!${process.execPath}
const { appendFileSync, copyFileSync } = require('node:fs');
const { join } = require('node:path');
const args = process.argv.slice(2);
if (args[0] === '--help') {
  process.stdout.write('--max-filesize\\n');
  process.exit(0);
}
appendFileSync(${JSON.stringify(curlLog)}, JSON.stringify(args) + '\\n');
const url = args.at(-1);
const base = ${JSON.stringify(base)};
const name = url.slice(base.length);
const output = args.indexOf('--output');
if (!url.startsWith(base) || !${JSON.stringify([archive, `${archive}.sha256`])}.includes(name) || output < 0) process.exit(22);
copyFileSync(join(${JSON.stringify(fixture)}, name), args[output + 1]);
process.stdout.write(url);
`, { mode: 0o755 });

    // Record the literal extraction arguments and leave a partial candidate on
    // failure. Archive listing and successful extraction still use real tar.
    writeFileSync(join(shims, 'tar'), `#!/bin/sh
if [ "$2" = '-xzf' ]; then
  if [ "$TEST_FAIL_EXTRACTION" = '1' ]; then
    printf partial > "$5/phantom" || exit 43
    printf '%s\\0' "$@" > "$TEST_TAR_LOG"
    exit 42
  fi
  printf '%s\\0' "$@" > "$TEST_TAR_LOG"
fi
exec /usr/bin/tar "$@"
`, { mode: 0o755 });

    const result = spawnSync('/bin/bash', [installer], {
      cwd: root,
      encoding: 'utf8',
      timeout: 30000,
      env: {
        HOME: home,
        SHELL: '/bin/bash',
        PATH: `${shims}:/usr/bin:/bin`,
        PHANTOM_INSTALL_DIR: install,
        PHANTOM_TEST_ALLOW_INSTALLER_OVERRIDES: '1',
        PHANTOM_TAG: 'v1.2.3',
        TEST_TAR_LOG: tarLog,
        TEST_FAIL_EXTRACTION: failExtraction ? '1' : '0',
      },
    });
    assert.ifError(result.error);
    assert.equal(result.signal, null);

    const downloads = readFileSync(curlLog, 'utf8').trim().split('\n').map(JSON.parse);
    assert.equal(downloads.length, 2, 'archive and checksum both use the curl shim');
    const stage = dirname(dirname(downloads[0][downloads[0].indexOf('--output') + 1]));
    assert.equal(dirname(stage), parent);
    assert.match(basename(stage), /^\.phantom bin\.install\.[A-Za-z0-9]{6}$/);
    for (const [i, name] of [archive, `${archive}.sha256`].entries()) {
      const args = downloads[i];
      assert.deepEqual(args.slice(args.indexOf('--output')), [
        '--output', join(stage, 'download', name), '--write-out', '%{url_effective}', `${base}${name}`,
      ], 'curl receives the complete spaced destination as one argument');
    }
    assert.deepEqual(readFileSync(tarLog, 'utf8').split('\0'), [
      '--no-same-owner', '-xzf', join(stage, 'download', archive), '-C', join(stage, 'candidate'), '',
    ], 'tar receives both spaced staging paths as single arguments');

    if (failExtraction) {
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /could not extract release archive/);
      assert.equal(readFileSync(join(install, 'old-install'), 'utf8'), 'previous');
      assert.deepEqual(readdirSync(install), ['old-install']);
      assert.deepEqual(readdirSync(home), []);
    } else {
      assert.equal(result.status, 0, result.stderr);
      assert.match(result.stdout, /installed to /);
      for (const name of ['phantom', 'phantom-mcp']) {
        assert.equal(readFileSync(join(install, name), 'utf8'), `#!/bin/sh\necho "${name} 1.2.3"\n`);
      }
      assert.deepEqual(readdirSync(install).sort(), ['.phantom-install-source.json', 'phantom', 'phantom-mcp']);
      assert.equal(readFileSync(join(home, '.bashrc'), 'utf8'), `\n# phantom-secrets PATH\nexport PATH="${install}:$PATH"\n`);
      assert.deepEqual(readdirSync(home), ['.bashrc']);
    }
    assert.equal(existsSync(stage), false, 'the populated staging directory is removed');
    assert.deepEqual(readdirSync(parent), ['phantom bin'], 'no staging, backup, or lock remains');
    assert.deepEqual(readdirSync(root).sort(), [
      'curl.jsonl', 'fixture', 'home directory', 'install parent', 'payload', 'shims', 'tar.args',
    ], 'no split-path files or directories remain');
  });
}
