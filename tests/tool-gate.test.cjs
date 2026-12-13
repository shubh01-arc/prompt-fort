const assert = require('node:assert/strict');

const fields = new Map();
global.document = {
  getElementById(id) {
    if (!fields.has(id)) fields.set(id, { value: '', addEventListener() {} });
    return fields.get(id);
  }
};
global.window = {};
require('../tool-gate.js');

const { decideToolCall } = window.promptFortToolGate;

const basePolicy = [{
  name: 'lookup',
  parameters: {
    type: 'object',
    properties: { query: { type: 'string' } },
    required: ['query'],
    additionalProperties: false
  }
}];

assert.equal(decideToolCall(JSON.stringify(basePolicy), JSON.stringify({ name: 'lookup', arguments: { query: 'docs' } })).name, 'lookup');
assert.throws(
  () => decideToolCall(JSON.stringify([{ name: 'lookup', parameters: { type: 'object', properties: { query: { type: 'string', minLength: 3 } } } }]), JSON.stringify({ name: 'lookup', arguments: { query: 'x' } })),
  /Unsupported JSON Schema keyword “minLength”/
);
assert.throws(
  () => decideToolCall(JSON.stringify(basePolicy), JSON.stringify({ name: 'delete_record', arguments: {} })),
  /not in the allowed tool list/
);
console.log('Tool gate checks passed.');

