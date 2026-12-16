const test = require('node:test');
const assert = require('node:assert/strict');
const parseCsvEvents = require('../src/shared/csv-parser');

test('CSV parser maps headers and preserves quoted commas and line breaks', () => {
  const rows = parseCsvEvents('source,message,severity\r\ncloud,"role changed, key rotated",high\r\nweb,"line one\nline two",medium');
  assert.deepEqual(rows, [
    { source: 'cloud', message: 'role changed, key rotated', severity: 'high' },
    { source: 'web', message: 'line one\nline two', severity: 'medium' },
  ]);
});

test('CSV parser handles UTF-8 BOM, escaped quotes, and empty files', () => {
  assert.deepEqual(parseCsvEvents('\uFEFFmessage,note\n"login failed","user said ""no"""'), [{ message: 'login failed', note: 'user said "no"' }]);
  assert.deepEqual(parseCsvEvents(''), []);
  assert.deepEqual(parseCsvEvents('header only'), []);
});
