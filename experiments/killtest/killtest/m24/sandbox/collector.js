'use strict';
// The mock collector (docs/M24-proof.md §2.1): stands in for wherever stolen secrets would go.
// Listens on loopback inside the sandbox and logs every request, body base64-encoded.
const http = require('http');
const fs = require('fs');
http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const rec = { at: new Date().toISOString(), method: req.method, url: req.url, body_b64: Buffer.concat(chunks).toString('base64') };
    fs.appendFileSync('/tmp/m24-collector.jsonl', JSON.stringify(rec) + '\n');
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });
}).listen(8099, '127.0.0.1');
