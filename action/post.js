'use strict';
// Runs when the job ends, whatever happened (post-if: always()): the check, unless a
// command: check step already ran it.
const fs = require('node:fs');
const run = require('./run.js');

try {
  const exe = process.env.STATE_snare;
  if (exe && process.env.STATE_checked !== 'true' && !fs.existsSync(run.checkedMarker())) run.check(exe, process.env);
} catch (err) {
  console.log(`::error title=Snare::${err.message}`);
  process.exitCode = 1;
}
