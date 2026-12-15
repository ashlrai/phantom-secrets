import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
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
