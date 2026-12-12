'use strict';
// Pure helpers for the Snare action (docs/M20-ci-action.md). Node built-ins only: the action
// ships no dependencies.

const crypto = require('node:crypto');

const REPO = 'danielguillaumont/snare';

// assetName is the release archive for this runner, as scripts/build-release.sh names it.
function assetName(version, platform, arch) {
  const os = { linux: 'linux', darwin: 'darwin', win32: 'windows' }[platform];
  const a = { x64: 'amd64', arm64: 'arm64' }[arch];
  if (!os || !a) throw new Error(`no snare release for ${platform}/${arch}`);
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error(`snare-version ${JSON.stringify(version)}: want X.Y.Z`);
  const dir = `snare_${version}_${os}_${a}`;
  return { dir, file: dir + (os === 'windows' ? '.zip' : '.tar.gz'), exe: os === 'windows' ? 'snare.exe' : 'snare' };
}

function releaseURL(version, file) {
  return `https://github.com/${REPO}/releases/download/v${version}/${file}`;
}

// parseSums reads a sha256sum file: "<hex>  <name>" per line.
function parseSums(text) {
  const out = new Map();
  for (const line of text.split(/\r?\n/)) {
    const m = /^([0-9a-f]{64})\s+\*?(\S+)$/.exec(line.trim());
    if (m) out.set(m[2], m[1]);
  }
  return out;
}

// verify throws unless buf's SHA-256 is the one SHA256SUMS lists for file.
function verify(buf, sums, file) {
  const want = sums.get(file);
  if (!want) throw new Error(`${file} is not in SHA256SUMS: refusing to run it`);
  const got = crypto.createHash('sha256').update(buf).digest('hex');
  if (got !== want) throw new Error(`${file}: SHA-256 ${got} does not match SHA256SUMS (${want}): refusing to run it`);
}

// input reads an action input the way the runner passes it.
function input(env, name) {
  return (env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`] || '').trim();
}

const COMMANDS = new Set(['start', 'check']);
const FAIL_ON = new Set(['alert', 'warning', 'never']);

// startArgs and checkArgs build the snare ci command lines from the inputs.
function startArgs(env, dir) {
  const args = ['ci', 'start', '-dir', dir, '-workspace', input(env, 'workspace'), '-env-names', input(env, 'honey-env')];
  const hooks = input(env, 'hooks') || 'claude-code';
  if (hooks === 'none') args.push('-claude-settings', 'none');
  else if (hooks !== 'claude-code') throw new Error(`hooks ${JSON.stringify(hooks)}: want claude-code or none`);
  if (input(env, 'mcp-config')) args.push('-mcp-config', input(env, 'mcp-config'));
  if (input(env, 'server-url')) args.push('-server-url', input(env, 'server-url'));
  return args;
}

function checkArgs(env, dir) {
  const failOn = input(env, 'fail-on') || 'alert';
  if (!FAIL_ON.has(failOn)) throw new Error(`fail-on ${JSON.stringify(failOn)}: want alert, warning or never`);
  return ['ci', 'check', '-dir', dir, '-fail-on', failOn];
}

function command(env) {
  const c = input(env, 'command') || 'start';
  if (!COMMANDS.has(c)) throw new Error(`command ${JSON.stringify(c)}: want start or check`);
  return c;
}

module.exports = { assetName, releaseURL, parseSums, verify, input, startArgs, checkArgs, command };
