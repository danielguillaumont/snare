'use strict';
// Shared runtime for main.js and post.js: find or fetch snare, run it, keep state.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const lib = require('./lib.js');

function saveState(name, value) {
  if (process.env.GITHUB_STATE) fs.appendFileSync(process.env.GITHUB_STATE, `${name}=${value}\n`);
}

function stateDir() {
  return path.join(process.env.RUNNER_TEMP || os.tmpdir(), 'snare');
}

async function fetchBuf(url) {
  const r = await fetch(url, { redirect: 'follow' });
  if (!r.ok) throw new Error(`GET ${url}: ${r.status}`);
  return Buffer.from(await r.arrayBuffer());
}

// resolveSnare returns a snare binary: snare-path, or the release download, verified.
async function resolveSnare(env) {
  const given = lib.input(env, 'snare-path');
  if (given) return path.resolve(given);
  const version = lib.input(env, 'snare-version');
  const a = lib.assetName(version, process.platform, process.arch);
  const sums = lib.parseSums((await fetchBuf(lib.releaseURL(version, 'SHA256SUMS'))).toString('utf8'));
  const archive = await fetchBuf(lib.releaseURL(version, a.file));
  lib.verify(archive, sums, a.file);
  const dest = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP || os.tmpdir(), 'snare-bin-'));
  const file = path.join(dest, a.file);
  fs.writeFileSync(file, archive);
  // On Windows, Windows' own bsdtar: it reads zip, and a GNU tar earlier on PATH (Git's)
  // would take "C:" in the path for a remote host.
  const tar = process.platform === 'win32' ? path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe') : 'tar';
  execFileSync(tar, ['-xf', file, '-C', dest]);
  const exe = path.join(dest, a.dir, a.exe);
  if (process.platform !== 'win32') fs.chmodSync(exe, 0o755);
  return exe;
}

// snare runs the binary with output passed through, and returns its exit status.
function snare(exe, args, env) {
  const childEnv = { ...process.env };
  const key = lib.input(env, 'admin-key');
  if (key) childEnv.SNARE_ADMIN_KEY = key;
  const r = spawnSync(exe, args, { stdio: 'inherit', env: childEnv });
  if (r.error) throw r.error;
  return r.status;
}

// checkedMarker records that this job's check ran. State is per step, so a second uses: of
// the action with command: check can't tell the first one's post step; this file can.
function checkedMarker() {
  return stateDir() + '.checked';
}

function check(exe, env) {
  const code = snare(exe, lib.checkArgs(env, stateDir()), env);
  saveState('checked', 'true');
  fs.writeFileSync(checkedMarker(), String(code));
  if (code !== 0) {
    process.exitCode = 1;
    console.log('::error title=Snare::the job touched a tripwire or the check could not run (see the job summary)');
  }
}

module.exports = { saveState, stateDir, resolveSnare, snare, check, checkedMarker };
