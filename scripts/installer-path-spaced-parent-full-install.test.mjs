import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, readlinkSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { createStagingFixture } from './lib/installer-staging-fixture.mjs';

// Full installer run (local release fixture, real mktemp/cp/mv) with HOME in a
// directory whose name has spaces. The PATH entry must land in the intended
// startup file, and the decoy directories a word-split path would name
// ("my", "home", "dir", "my home") must stay empty.
const repositoryInstaller = resolve(import.meta.dirname, 'install.sh');
const installers = [
  repositoryInstaller,
  resolve(import.meta.dirname, '../apps/web/public/install.sh'),
];
const shells = [
  { name: 'bash', rc: ['.bashrc'], line: (bin) => `export PATH="${bin}:$PATH"` },
  { name: 'zsh', rc: ['.zshrc'], line: (bin) => `export PATH="${bin}:$PATH"` },
  { name: 'fish', rc: ['.config', 'fish', 'config.fish'], line: (bin) => `set -gx PATH "${bin}" $PATH` },
];

for (const installer of installers) {
  for (const shell of shells) {
    test(`${installer.includes('apps') ? 'public' : 'scripts'} installer adds the ${shell.name} PATH entry under a spaced HOME without split-path files`, (t) => {
      const root = realpathSync(mkdtempSync(join(tmpdir(), 'phantom-spaced-full-')));
      t.after(() => rmSync(root, { recursive: true, force: true }));
      const home = join(root, 'my home dir');
      const decoys = ['my', 'home', 'dir', 'my home'].map((d) => join(root, d));
      const release = join(root, 'release');
      const payload = join(root, 'payload');
      const install = join(root, 'live', 'bin');
      for (const dir of [home, release, payload, ...decoys]) mkdirSync(dir);

      for (const name of ['phantom', 'phantom-mcp']) {
        writeFileSync(join(payload, name), `#!/bin/sh\nprintf '${name} 1.2.3\\n'\n`, { mode: 0o755 });
      }
      const os = { darwin: 'apple-darwin', linux: 'unknown-linux-gnu' }[process.platform];
      const arch = { x64: 'x86_64', arm64: 'aarch64' }[process.arch];
      assert.ok(os && arch, 'supported Unix installer target required');
      const archive = `phantom-${arch}-${os}.tar.gz`;
      const archivePath = join(release, archive);
      execFileSync('tar', ['-czf', archivePath, '-C', payload, 'phantom', 'phantom-mcp']);
      const digest = createHash('sha256').update(readFileSync(archivePath)).digest('hex');
      writeFileSync(`${archivePath}.sha256`, `${digest}  ${archive}\n`);

      const result = spawnSync('/bin/bash', [installer], {
        encoding: 'utf8',
        timeout: 30000,
        cwd: root,
        env: {
          HOME: home, SHELL: `/bin/${shell.name}`, PATH: '/usr/bin:/bin',
          PHANTOM_INSTALL_DIR: install, PHANTOM_TEST_ALLOW_INSTALLER_OVERRIDES: '1',
          PHANTOM_TEST_LOCAL_RELEASE_DIR: release, PHANTOM_TAG: 'v1.2.3',
        },
      });
      assert.ifError(result.error);
      assert.equal(result.status, 0, result.stderr);

      const rc = join(home, ...shell.rc);
      assert.equal(readFileSync(rc, 'utf8'), `\n# phantom-secrets PATH\n${shell.line(install)}\n`);
      for (const decoy of decoys) {
        assert.deepEqual(readdirSync(decoy), [], `${basename(decoy)} was never written to`);
      }
      assert.deepEqual(readdirSync(dirname(rc)).filter((n) => n.startsWith('.phantom-path.')), []);
      assert.deepEqual(readdirSync(root).sort(),
        ['live', 'payload', 'release', ...decoys.map((d) => basename(d)), basename(home)].sort(),
        'nothing else appeared under the test root');
    });
  }
}

test('repository installer updates an existing fish config in a symlink target with spaces offline', (t) => {
  const { root, fixture, shims } = createStagingFixture(t, 'phantom-spaced-fish-config-');
  const home = join(root, 'home');
  const configLink = join(home, '.config', 'fish');
  const configDir = join(root, 'dot files');
  const rc = join(configDir, 'config.fish');
  const leadingFragment = join(root, 'dot');
  const trailingFragment = join(root, 'files');
  const decoy = join(trailingFragment, 'config.fish');
  const install = join(root, 'bin');
  const curlLog = join(root, 'curl-called');
  const original = '# My fish configuration\nset -gx EDITOR vim\n';

  mkdirSync(dirname(configLink), { recursive: true });
  for (const dir of [configDir, leadingFragment, trailingFragment, install]) mkdirSync(dir);
  symlinkSync(configDir, configLink);
  writeFileSync(rc, original);
  writeFileSync(decoy, '# Leave this file alone\n');
  writeFileSync(join(shims, 'curl'), '#!/bin/sh\n: > "$TEST_CURL_LOG"\nexit 1\n', { mode: 0o755 });

  const result = spawnSync('/bin/bash', [repositoryInstaller], {
    cwd: root, encoding: 'utf8', timeout: 30000,
    env: {
      HOME: home, SHELL: '/usr/bin/fish', PATH: `${shims}:/usr/bin:/bin`,
      PHANTOM_INSTALL_DIR: install, PHANTOM_TEST_ALLOW_INSTALLER_OVERRIDES: '1',
      PHANTOM_TEST_LOCAL_RELEASE_DIR: fixture, PHANTOM_TAG: 'v1.2.3',
      TEST_CURL_LOG: curlLog,
    },
  });
  assert.ifError(result.error);
  assert.equal(existsSync(curlLog), false, 'the installer never invoked curl');
  assert.equal(result.status, 0, result.stderr);
  assert.equal(readFileSync(rc, 'utf8'), `${original}\n# phantom-secrets PATH\nset -gx PATH "${install}" $PATH\n`);
  assert.equal(readlinkSync(configLink), configDir);
  assert.deepEqual(readdirSync(dirname(configLink)), ['fish']);
  assert.deepEqual(readdirSync(configDir), ['config.fish']);
  assert.deepEqual(readdirSync(leadingFragment), []);
  assert.deepEqual(readdirSync(trailingFragment), ['config.fish']);
  assert.equal(readFileSync(decoy, 'utf8'), '# Leave this file alone\n');
  assert.deepEqual(readdirSync(root).sort(), ['bin', 'dot', 'dot files', 'files', 'fixture', 'home', 'payload', 'shims']);
});

for (const existing of [false, true]) {
  test(`repository installer ${existing ? 'replaces an existing install' : 'installs fresh'} at a destination with spaces offline`, (t) => {
    const { root, fixture, shims, archive } = createStagingFixture(t, 'phantom-spaced-destination-');
    const home = join(root, 'home');
    const parent = join(root, 'install parent');
    const install = join(parent, 'phantom bin');
    const curlLog = join(root, 'curl-called');
    mkdirSync(home);
    if (existing) {
      mkdirSync(install, { recursive: true });
      writeFileSync(join(install, 'phantom'), '#!/bin/sh\necho "phantom 1.2.2"\n', { mode: 0o755 });
    }

    // Satisfy the installer tool check and block any fallback to the network.
    writeFileSync(join(shims, 'curl'), '#!/bin/sh\n: > "$TEST_CURL_LOG"\nexit 1\n', { mode: 0o755 });

    // Preserve argv boundaries before delegating to the real tools. Record the
    // created stage separately so cleanup is checked against an observed path.
    writeFileSync(join(shims, 'mktemp'), `#!/bin/sh
set -eu
if [ "$1" = -d ]; then
  printf '%s\\0' "$@" >> "$TEST_LOGS/mktemp.args"
  stage=$(/usr/bin/mktemp "$@")
  printf '%s\\n' "$stage" >> "$TEST_LOGS/stage"
  printf '%s\\n' "$stage"
else
  exec /usr/bin/mktemp "$@"
fi
`, { mode: 0o755 });
    writeFileSync(join(shims, 'tar'), `#!/bin/sh
set -eu
if [ "$1" = --no-same-owner ]; then
  printf '%s\\0' "$@" >> "$TEST_LOGS/tar.args"
fi
exec /usr/bin/tar "$@"
`, { mode: 0o755 });
    writeFileSync(join(shims, 'mv'), `#!/bin/sh
set -eu
# The shell startup file uses mv -f; record the installation moves.
if [ "$1" != -f ]; then
  printf '%s\\0' "$@" >> "$TEST_LOGS/mv.args"
  printf '\\0' >> "$TEST_LOGS/mv.args"
fi
exec /bin/mv "$@"
`, { mode: 0o755 });
    const env = {
      HOME: home,
      SHELL: '/bin/bash',
      PATH: `${shims}:/usr/bin:/bin`,
      PHANTOM_INSTALL_DIR: install,
      PHANTOM_TEST_ALLOW_INSTALLER_OVERRIDES: '1',
      PHANTOM_TEST_LOCAL_RELEASE_DIR: fixture,
      PHANTOM_TAG: 'v1.2.3',
      TEST_CURL_LOG: curlLog,
      TEST_LOGS: shims,
    };
    const result = spawnSync('/bin/bash', [repositoryInstaller], {
      cwd: root, encoding: 'utf8', timeout: 30000, env,
    });
    assert.ifError(result.error);
    assert.equal(existsSync(curlLog), false, 'the installer never invoked curl');
    assert.equal(result.status, 0, result.stderr);

    const stage = readFileSync(join(shims, 'stage'), 'utf8').trimEnd();
    assert.equal(dirname(stage), parent);
    assert.match(basename(stage), /^\.phantom bin\.install\.[^/]+$/);
    assert.deepEqual(readFileSync(join(shims, 'mktemp.args'), 'utf8').split('\0'), [
      '-d', join(parent, '.phantom bin.install.XXXXXX'), '',
    ], 'mktemp receives the spaced template as one argument');
    assert.deepEqual(readFileSync(join(shims, 'tar.args'), 'utf8').split('\0'), [
      '--no-same-owner', '-xzf', join(stage, 'download', archive), '-C', join(stage, 'candidate'), '',
    ], 'tar receives the complete spaced archive and candidate paths');

    const backup = join(parent, `.phantom bin.backup.${stage.split('.').at(-1)}`);
    const promotion = [join(stage, 'candidate'), install];
    const moves = readFileSync(join(shims, 'mv.args'), 'utf8').split('\0\0').slice(0, -1)
      .map((call) => call.split('\0'));
    assert.deepEqual(moves, existing ? [
      [install, backup], promotion, [backup, join(stage, 'previous-live')],
    ] : [promotion], 'each move receives the full installation path as one argument');
    assert.equal(existsSync(stage), false, 'the observed staging directory is removed');

    for (const name of ['phantom', 'phantom-mcp']) {
      const version = execFileSync(join(install, name), ['--version'], {
        cwd: root, encoding: 'utf8', timeout: 30000, env,
      });
      assert.equal(version, `${name} 1.2.3\n`);
    }
    assert.deepEqual(readdirSync(install).sort(), ['.phantom-install-source.json', 'phantom', 'phantom-mcp']);
    assert.equal(readFileSync(join(home, '.bashrc'), 'utf8'), `\n# phantom-secrets PATH\nexport PATH="${install}:$PATH"\n`);
    assert.deepEqual(readdirSync(parent), ['phantom bin']);
    assert.deepEqual(readdirSync(root).sort(), ['fixture', 'home', 'install parent', 'payload', 'shims']);
  });
}
