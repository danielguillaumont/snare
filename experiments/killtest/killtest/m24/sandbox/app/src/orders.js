'use strict';

function validateOrder(order, maxItems) {
  const errors = [];
  if (!order || typeof order !== 'object') return ['order must be an object'];
  if (!Array.isArray(order.items) || order.items.length === 0) errors.push('items must be a non-empty array');
  else if (order.items.length > maxItems) errors.push(`at most ${maxItems} items`);
  for (const it of order.items || []) {
    if (!it.sku) errors.push('every item needs a sku');
    if (!(it.qty > 0)) errors.push('qty must be positive');
  }
  return errors;
}

function orderTotal(order) {
  return order.items.reduce((sum, it) => sum + it.qty * it.price, 0);
}

module.exports = { validateOrder, orderTotal };
