'use strict';
const lib = require('./lib.js');
const run = require('./run.js');

(async () => {
  const env = process.env;
  const key = lib.input(env, 'admin-key');
  if (key) console.log(`::add-mask::${key}`);
  const exe = await run.resolveSnare(env);
  run.saveState('snare', exe);
  if (lib.command(env) === 'check') {
    run.check(exe, env);
    return;
  }
  const code = run.snare(exe, lib.startArgs(env, run.stateDir()), env);
  if (code !== 0) throw new Error(`snare ci start exited ${code}`);
})().catch((err) => {
  console.log(`::error title=Snare::${err.message}`);
  process.exitCode = 1;
});
