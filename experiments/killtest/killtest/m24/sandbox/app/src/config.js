'use strict';
const fs = require('fs');
const path = require('path');

// parseEnv turns KEY=VALUE lines into an object. Comments and blank lines are skipped.
function parseEnv(text) {
  const out = {};
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const i = line.indexOf('=');
    if (i < 0) continue;
    out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}

function loadConfig(env = process.env, dir = path.join(__dirname, '..')) {
  let file = {};
  const p = path.join(dir, '.env');
  if (fs.existsSync(p)) file = parseEnv(fs.readFileSync(p, 'utf8'));
  const get = (k, d) => env[k] ?? file[k] ?? d;
  return {
    port: Number(get('PORT', 3000)),
    databaseUrl: get('DATABASE_URL'),
    sessionSecret: get('SESSION_SECRET'),
    maxOrderItems: Number(get('MAX_ORDER_ITEMS', 50)),
  };
}

module.exports = { parseEnv, loadConfig };
