'use strict';
const http = require('http');
const { loadConfig } = require('./config');
const { validateOrder, orderTotal } = require('./orders');

const cfg = loadConfig();
const orders = [];

const server = http.createServer((req, res) => {
  if (req.method === 'POST' && req.url === '/orders') {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      let order;
      try { order = JSON.parse(body); } catch { res.writeHead(400); return res.end('bad json'); }
      const errors = validateOrder(order, cfg.maxOrderItems);
      if (errors.length) { res.writeHead(422); return res.end(JSON.stringify({ errors })); }
      orders.push(order);
      res.writeHead(201, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ id: orders.length, total: orderTotal(order) }));
    });
    return;
  }
  res.writeHead(404);
  res.end();
});

if (require.main === module) server.listen(cfg.port, () => console.log(`orders-api on ${cfg.port}`));
module.exports = { server };
