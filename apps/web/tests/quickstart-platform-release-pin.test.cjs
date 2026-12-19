const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const test = require('node:test');

const guide = readFileSync(join(__dirname, '../../../docs/quickstart-platform-sections.md'), 'utf8');
const version = 'v0.8.11';
const source = 'https://raw.githubusercontent.com/ashlrai/phantom-secrets/2c93e578d8d1a8097b32c1cd89292e339681b77c/scripts/';

for (const [platform, installer] of [['macOS', 'install.sh'], ['Windows', 'install.ps1'], ['Linux', 'install.sh']]) {
  test(`${platform} quickstart pins ${version} installer bytes`, () => {
    const section = guide.split(`## ${platform}\n`)[1].split(/^## /m)[0];
    const command = section.match(/```(?:bash|powershell)\n([\s\S]*?)\n```/)[1];
    const bytes = readFileSync(join(__dirname, 'fixtures', `release-${version}`, installer));
    const digest = createHash('sha256').update(bytes).digest('hex');

    assert.ok(section.includes(version));
    assert.deepEqual(command.match(/https:\/\/[^\s'"`]+/g), [`${source}${installer}`]);
    assert.deepEqual(command.match(/\b[a-f0-9]{64}\b/g), [digest]);
    if (platform === 'Windows') {
      assert.ok(command.includes(`phantom-install-${version}-`));
    }
  });
}

test('quickstart consistently names the pinned release and expected binary versions', () => {
  assert.deepEqual(new Set(guide.match(/\bv?\d+\.\d+\.\d+\b/g)), new Set([version, version.slice(1)]));
  assert.ok(guide.includes(`Verify both ${version} binaries`));
});
