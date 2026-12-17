import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createStagingFixture } from './lib/installer-staging-fixture.mjs';

// Staging follows the install parent so promotion stays on the same filesystem.
for (const [name, installer, destination] of [
  ['repository', 'install.sh', 'outside TMPDIR'],
  ['repository inside TMPDIR', 'install.sh', 'inside TMPDIR'],
  ['repository using the default destination', 'install.sh', 'default'],
  ['public', '../apps/web/public/install.sh', 'inside TMPDIR'],
]) test(`${name} installer succeeds with a space-containing TMPDIR and cleans staging`, (t) => {
  const { root, fixture, shims } = createStagingFixture(t, 'phantom-installer-tmpdir-spaces-');
  const mktempLog = join(root, 'mktemp.log');
  const createdLog = join(root, 'created.log');
  const curlLog = join(root, 'curl.log');
  const spacedTmp = join(root, 'tmp dir with spaces');
  const useDefault = destination === 'default';
  const home = join(useDefault ? spacedTmp : root, 'home');
  const installParent = {
    'outside TMPDIR': join(root, 'live'),
    'inside TMPDIR': join(spacedTmp, 'live'),
    default: join(home, '.phantom-secrets'),
  }[destination];
  const install = join(installParent, 'bin');
  for (const dir of [home, spacedTmp, install]) mkdirSync(dir, { recursive: true });
  writeFileSync(join(shims, 'mktemp'), `#!/bin/sh
printf '%s\\0' "$@" >> "$MK_TEMP_LOG"
created="$(/usr/bin/mktemp "$@")" || exit $?
printf '%s\\n' "$created" > "$CREATED_LOG"
printf '%s\\n' "$created"
`, { mode: 0o755 });
  writeFileSync(join(shims, 'curl'), `#!/bin/sh
: > "$CURL_LOG"
echo "unexpected network request" >&2
exit 99
`, { mode: 0o755 });
  writeFileSync(join(install, 'old-install'), 'previous');

  const result = spawnSync('/bin/bash', [fileURLToPath(new URL(installer, import.meta.url))], {
    encoding: 'utf8',
    timeout: 30000,
    cwd: root,
    env: {
      HOME: home,
      TMPDIR: spacedTmp,
      // Already on PATH, so the installer does not touch shell rc files.
      PATH: `${shims}:${install}:/usr/bin:/bin`,
      MK_TEMP_LOG: mktempLog,
      CREATED_LOG: createdLog,
      CURL_LOG: curlLog,
      ...(useDefault ? {} : { PHANTOM_INSTALL_DIR: install }),
      PHANTOM_TEST_ALLOW_INSTALLER_OVERRIDES: '1',
      PHANTOM_TEST_LOCAL_RELEASE_DIR: fixture,
      PHANTOM_TAG: 'v1.2.3',
    },
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /installed to /);
  assert.equal(existsSync(curlLog), false, 'the local release fixture bypasses curl');
  assert.deepEqual(readFileSync(mktempLog, 'utf8').split('\0'),
    ['-d', join(installParent, '.bin.install.XXXXXX'), ''],
    'one mktemp call receives the complete staging template as one argument');
  const created = readFileSync(createdLog, 'utf8').trimEnd();
  assert.equal(dirname(created), installParent, 'staging was created beside the install');
  assert.equal(existsSync(created), false, 'the staging directory returned by mktemp is removed');
  for (const name of ['phantom', 'phantom-mcp']) {
    assert.ok(existsSync(join(install, name)), `${name} is installed`);
  }
  assert.equal(existsSync(join(install, 'old-install')), false, 'previous install is replaced');
  assert.deepEqual(readdirSync(installParent), ['bin'], 'no staging, backup, or lock beside install');
  const expectedTmpEntries = { 'outside TMPDIR': [], 'inside TMPDIR': ['live'], default: ['home'] };
  assert.deepEqual(readdirSync(spacedTmp), expectedTmpEntries[destination], 'TMPDIR has no leftover artifacts');
  assert.deepEqual(readdirSync(home), useDefault ? ['.phantom-secrets'] : [], 'HOME has no leftover artifacts');
});
