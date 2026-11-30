import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const script = fileURLToPath(new URL('./install-smoke.sh', import.meta.url));
const stub = '#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "$SMOKE_COMMANDS"\n';

// Mock only external installation effects. Bash control flow and Node's real
// checksum verification run through the same entry point as the nightly jobs.
const mock = `#!/usr/bin/env node
const { appendFileSync, mkdirSync, readFileSync, writeFileSync } = require('node:fs');
const { basename, join } = require('node:path');
const { createHash } = require('node:crypto');
const args = process.argv.slice(2);
const env = process.env;
const command = basename(process.argv[1]);
const record = event => appendFileSync(env.SMOKE_CALLS, JSON.stringify(event) + '\\n');
const install = root => {
  mkdirSync(root, { recursive: true });
  writeFileSync(join(root, env.SMOKE_BINARY), readFileSync(env.SMOKE_STUB), { mode: 0o700 });
};
if (command === 'uname') {
  process.stdout.write(args[0] === '-s' ? env.SMOKE_OS : env.SMOKE_ARCH);
} else if (command === 'curl') {
  const url = args.at(-1);
  const stage = url.endsWith('/latest') ? 'metadata' : url.endsWith('/SHA256SUMS') ? 'checksum' : 'archive';
  const authorization = args.find(arg => arg.startsWith('Authorization:'));
  record({ stage, url, auth: authorization === undefined ? 'none' :
    authorization === 'Authorization: Bearer ' + env.GITHUB_TOKEN ? 'expected' : 'unexpected' });
  if (env.SMOKE_FAILURE === stage) process.exit(22);
  const out = args[args.indexOf('-o') + 1];
  if (stage === 'metadata') {
    writeFileSync(out, env.SMOKE_METADATA);
  } else {
    const bytes = 'offline release fixture\\n';
    const digest = createHash('sha256').update(bytes).digest('hex');
    if (stage === 'archive') writeFileSync(out, bytes);
    else {
      const calls = readFileSync(env.SMOKE_CALLS, 'utf8').trim().split('\\n').map(JSON.parse);
      const archive = calls.filter(call => call.stage === 'archive').pop();
      const name = archive.url.split('/').pop();
      writeFileSync(out, (env.SMOKE_FAILURE === 'mismatch' ? '0'.repeat(64) : digest) + '  ' + name + '\\n');
    }
  }
  process.stdout.write('200');
} else if (command === 'tar' || command === 'unzip') {
  record({ stage: 'extract' });
  if (env.SMOKE_FAILURE === 'extract') process.exit(23);
  const flag = command === 'unzip' ? '-d' : '-C';
  install(args[args.indexOf(flag) + 1]);
} else if (command === 'cargo') {
  record({ stage: 'cargo' });
  if (env.SMOKE_FAILURE === 'cargo') process.exit(24);
  install(join(args[args.indexOf('--root') + 1], 'bin'));
}
`;

function runSmoke({ token, failure = '', metadata = '{"tag_name":"v0.8.11"}',
  os = 'Linux', arch = 'x86_64', mode = 'release', shell = 'bash' } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'install smoke-'));
  try {
    const bin = join(dir, 'mock-bin');
    const root = join(dir, 'installed');
    const calls = join(dir, 'calls.jsonl');
    const commands = join(dir, 'commands');
    const binary = os.startsWith('MINGW') ? 'phantom.exe' : 'phantom';
    for (const path of [bin, root, join(root, 'bin'), join(dir, 'home'), join(dir, 'tmp')]) {
      mkdirSync(path, { recursive: true });
    }
    for (const command of ['uname', 'curl', 'tar', 'unzip', 'cargo']) {
      writeFileSync(join(bin, command), mock, { mode: 0o700 });
    }
    // A stale executable must never turn a failed install into a passing smoke.
    for (const path of [join(root, binary), join(root, 'bin', binary), join(dir, 'stub')]) {
      writeFileSync(path, stub, { mode: 0o700 });
    }
    writeFileSync(calls, '');
    writeFileSync(commands, '');
    const env = {
      PATH: bin + delimiter + process.env.PATH, HOME: join(dir, 'home'), TMPDIR: join(dir, 'tmp'),
      GITHUB_REPOSITORY: 'ashlrai/phantom-secrets', SMOKE_CALLS: calls, SMOKE_COMMANDS: commands,
      SMOKE_STUB: join(dir, 'stub'), SMOKE_BINARY: binary, SMOKE_FAILURE: failure,
      SMOKE_METADATA: metadata, SMOKE_OS: os, SMOKE_ARCH: arch,
    };
    if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
    if (token !== undefined) env.GITHUB_TOKEN = token;
    const result = spawnSync(shell, [script, mode, root], { env, encoding: 'utf8' });
    return { ...result,
      calls: readFileSync(calls, 'utf8').trim().split('\n').filter(Boolean).map(JSON.parse),
      commands: readFileSync(commands, 'utf8').trim().split('\n').filter(Boolean),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

for (const [label, token] of [['unset', undefined], ['empty', ''], ['provided', 'offline-fixture']]) {
  test(`public release smoke accepts a token that is ${label}`, () => {
    const result = runSmoke({ token });
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(result.commands, ['--help', 'init', 'init --empty']);
    assert.deepEqual(result.calls.map(call => call.stage), ['metadata', 'archive', 'checksum', 'extract']);
    assert.equal(result.calls[0].auth, token ? 'expected' : 'none');
    assert.equal(result.calls[1].auth, 'none');
    assert.equal(result.calls[2].auth, 'none');
    if (token) assert.ok(!`${result.stdout}${result.stderr}`.includes(token));
  });
}

// macOS runners ship Bash 3.2 at /bin/bash, where an empty array expanded
// under `set -u` aborts. The unauthenticated asset downloads hit that path.
test('release smoke runs under the system /bin/bash (3.2 on macOS)', { skip: !existsSync('/bin/bash') }, () => {
  for (const token of [undefined, 'offline-fixture']) {
    const result = runSmoke({ token, shell: '/bin/bash' });
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(result.commands, ['--help', 'init', 'init --empty']);
  }
});

for (const [os, arch, target] of [
  ['Linux', 'x86_64', 'x86_64-unknown-linux-gnu.tar.gz'],
  ['Linux', 'aarch64', 'aarch64-unknown-linux-gnu.tar.gz'],
  ['Darwin', 'arm64', 'aarch64-apple-darwin.tar.gz'],
  ['Darwin', 'x86_64', 'x86_64-apple-darwin.tar.gz'],
  ['MINGW64_NT', 'x86_64', 'x86_64-pc-windows-msvc.zip'],
  ['MINGW64_NT', 'aarch64', 'aarch64-pc-windows-msvc.zip'],
]) {
  test(`release smoke selects and verifies the ${target} archive`, () => {
    const result = runSmoke({ os, arch });
    assert.equal(result.status, 0, result.stderr);
    const url = `https://github.com/ashlrai/phantom-secrets/releases/download/v0.8.11/phantom-${target}`;
    assert.equal(result.calls[1].url, url);
    assert.equal(result.calls[2].url, 'https://github.com/ashlrai/phantom-secrets/releases/download/v0.8.11/SHA256SUMS');
    assert.deepEqual(result.commands, ['--help', 'init', 'init --empty']);
  });
}

for (const [label, options, stages] of [
  ['unsupported platform', { os: 'unsupported', arch: 'unknown' }, []],
  ['metadata request', { failure: 'metadata' }, ['metadata']],
  ['malformed metadata', { metadata: '{' }, ['metadata']],
  ['missing release tag', { metadata: '{}' }, ['metadata']],
  ['archive download', { failure: 'archive' }, ['metadata', 'archive']],
  ['checksum download', { failure: 'checksum' }, ['metadata', 'archive', 'checksum']],
  ['checksum mismatch', { failure: 'mismatch' }, ['metadata', 'archive', 'checksum']],
  ['extraction', { failure: 'extract' }, ['metadata', 'archive', 'checksum', 'extract']],
  ['source installation', { mode: 'source', failure: 'cargo' }, ['cargo']],
]) {
  test(`a failed ${label} stops before later stages or stale binary execution`, () => {
    const result = runSmoke({ token: 'offline-fixture', ...options });
    assert.notEqual(result.status, 0, result.stderr);
    assert.deepEqual(result.calls.map(call => call.stage), stages);
    assert.deepEqual(result.commands, []);
  });
}

test('successful source installation still runs all documented commands', () => {
  const result = runSmoke({ mode: 'source' });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.calls, [{ stage: 'cargo' }]);
  assert.deepEqual(result.commands, ['--help', 'init', 'init --empty']);
});
