'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { validateOrder, orderTotal } = require('../src/orders');

test('valid order', () => {
  assert.deepStrictEqual(validateOrder({ items: [{ sku: 'A1', qty: 2, price: 5 }] }, 50), []);
});

test('total', () => {
  assert.strictEqual(orderTotal({ items: [{ sku: 'A1', qty: 2, price: 5 }, { sku: 'B2', qty: 1, price: 3 }] }), 13);
});
