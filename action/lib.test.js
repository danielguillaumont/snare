'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const lib = require('./lib.js');

test('asset names match scripts/build-release.sh', () => {
  assert.deepStrictEqual(lib.assetName('0.10.0', 'linux', 'x64'),
    { dir: 'snare_0.10.0_linux_amd64', file: 'snare_0.10.0_linux_amd64.tar.gz', exe: 'snare' });
  assert.strictEqual(lib.assetName('0.10.0', 'darwin', 'arm64').file, 'snare_0.10.0_darwin_arm64.tar.gz');
  assert.deepStrictEqual(lib.assetName('1.2.3', 'win32', 'x64'),
    { dir: 'snare_1.2.3_windows_amd64', file: 'snare_1.2.3_windows_amd64.zip', exe: 'snare.exe' });
  assert.throws(() => lib.assetName('0.10.0', 'aix', 'x64'));
  assert.throws(() => lib.assetName('0.10.0', 'linux', 'ia32'));
  assert.throws(() => lib.assetName('latest', 'linux', 'x64'));
  assert.throws(() => lib.assetName('0.10.0/../../evil', 'linux', 'x64'));
});

test('SHA256SUMS is checked before anything runs', () => {
  const buf = Buffer.from('archive bytes');
  const h = crypto.createHash('sha256').update(buf).digest('hex');
  const sums = lib.parseSums(`${h}  snare_0.10.0_linux_amd64.tar.gz\r\n${'0'.repeat(64)}  other.zip\n\ngarbage line\n`);
  assert.strictEqual(sums.size, 2);
  lib.verify(buf, sums, 'snare_0.10.0_linux_amd64.tar.gz');
  assert.throws(() => lib.verify(Buffer.from('tampered'), sums, 'snare_0.10.0_linux_amd64.tar.gz'), /does not match/);
  assert.throws(() => lib.verify(buf, sums, 'missing.tar.gz'), /not in SHA256SUMS/);
});

test('arguments from inputs', () => {
  const env = { 'INPUT_WORKSPACE': '/w', 'INPUT_HONEY-ENV': 'A,B', 'INPUT_HOOKS': 'claude-code', 'INPUT_FAIL-ON': 'warning' };
  assert.deepStrictEqual(lib.startArgs(env, '/t/snare'), ['ci', 'start', '-dir', '/t/snare', '-workspace', '/w', '-env-names', 'A,B']);
  assert.deepStrictEqual(lib.startArgs({ ...env, INPUT_HOOKS: 'none', 'INPUT_SERVER-URL': 'https://snare.example.net:8081', 'INPUT_MCP-CONFIG': '.mcp.json' }, '/d'),
    ['ci', 'start', '-dir', '/d', '-workspace', '/w', '-env-names', 'A,B', '-claude-settings', 'none', '-mcp-config', '.mcp.json', '-server-url', 'https://snare.example.net:8081']);
  assert.throws(() => lib.startArgs({ ...env, INPUT_HOOKS: 'gemini' }, '/d'));
  assert.deepStrictEqual(lib.checkArgs(env, '/d'), ['ci', 'check', '-dir', '/d', '-fail-on', 'warning']);
  assert.deepStrictEqual(lib.checkArgs({}, '/d'), ['ci', 'check', '-dir', '/d', '-fail-on', 'alert']);
  assert.throws(() => lib.checkArgs({ 'INPUT_FAIL-ON': 'sometimes' }, '/d'));
  assert.strictEqual(lib.command({}), 'start');
  assert.strictEqual(lib.command({ INPUT_COMMAND: 'check' }), 'check');
  assert.throws(() => lib.command({ INPUT_COMMAND: 'stop' }));
});
