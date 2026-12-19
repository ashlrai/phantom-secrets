import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const scriptDir = fileURLToPath(new URL('.', import.meta.url));
const ci = read('.github/workflows/ci.yml');
const lint = ci.slice(ci.indexOf('\n  lint:\n'), ci.indexOf('\n  dependency-policy:\n'));
const testMatrix = ci.slice(ci.indexOf('\n  test:\n'), ci.indexOf('\n  affected-tests:\n'));

// A test file that is only committed never runs. Every installer offline test
// must therefore be named in a ci.yml `node --test` command; the suite grew to
// dozens of unreferenced files once before. installer-syntax.test.mjs is the
// one exception: it runs in its own cross-platform step instead of the
// Linux-only offline step.
const lexicalCompare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const suite = [
  ...readdirSync(scriptDir)
    .filter((f) => /^(?:installer-.+|installers|public-installer-.+)\.test\.(?:mjs|js)$/.test(f))
    .map((f) => `scripts/${f}`),
  'scripts/release/native-installer-acceptance.test.mjs',
].sort(lexicalCompare);
assert.ok(suite.length > 10, 'expected to discover the installer offline suite');

test('every installer offline test file is referenced by ci.yml', () => {
  for (const file of suite) {
    assert.ok(ci.includes(file), `${file} has no node --test reference in ci.yml`);
  }
});

test('the offline installer step runs exactly the unwired-by-elsewhere suite', () => {
  const step = lint.match(/- name: Run direct installer offline tests\n(?:.|\n)*?(?=^      - name:)/m);
  assert.ok(step, 'offline installer test step not found in Lint');
  const paths = [...step[0].matchAll(/scripts\/\S+\.test\.(?:mjs|js)/g)].map((m) => m[0]);
  assert.deepEqual(
    paths.sort(lexicalCompare),
    suite.filter((f) => f !== 'scripts/installer-syntax.test.mjs'),
    'offline installer step must list every installer test file except installer-syntax',
  );
});

test('the Linux installer suite runs in parallel with the full Rust matrix only', () => {
  assert.doesNotMatch(lint, /^    needs:/m);
  assert.match(lint, /^    runs-on: ubuntu-latest$/m);
  assert.match(lint, /id: installer_node\n\s+if: steps\.scope\.outputs\.rust == 'true' && github\.event_name != 'pull_request' && github\.event_name != 'merge_group'/);
  const installerSteps = lint.slice(lint.indexOf('      - name: Install zsh for installer startup tests'));
  const names = [...installerSteps.matchAll(/^      - name: (.*)\n        if: steps\.installer_node\.outcome == 'success'$/gm)].map(match => match[1]);
  assert.equal(names.length, 11);
  for (const name of names) assert.ok(!testMatrix.includes(`- name: ${name}\n`), name);
  assert.match(testMatrix, /name: Check installer shell syntax\n\s+if: runner\.os == 'macOS'/);
});

test('Lint preserves the fast installer checks on PRs and the queue and avoids repeating them on full CI', () => {
  const body = lint.match(/- name: Check installer shell syntax\n[\s\S]*?run: \|\n([\s\S]*?)(?=^      - )/m)?.[1];
  assert.ok(body);
  for (const event of ['pull_request', 'merge_group', 'schedule', 'workflow_dispatch', 'workflow_call']) {
    const output = execFileSync('bash', ['-c', `node() { printf '%s\\n' "$@"; };\n${body}`], {
      env: { ...process.env, GITHUB_EVENT_NAME: event }, encoding: 'utf8',
    }).trim().split('\n');
    const files = ['--test', 'scripts/installer-syntax.test.mjs'];
    if (event === 'pull_request' || event === 'merge_group') {
      files.push('scripts/installer-unwritable-tempdir.test.mjs', 'scripts/installer-path-success-cleanup.test.mjs');
    }
    assert.deepEqual(output, files, event);
  }
});
