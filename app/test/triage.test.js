const test = require('node:test');
const assert = require('node:assert/strict');
const { evaluateHumanTriage } = require('../lib/siem/triage');

test('low severity stays visible as monitor and is not closed', () => {
  const alert = { severity: 'low', status: 'new', title: 'Routine event' };
  const result = evaluateHumanTriage(alert);
  assert.equal(result.needsHuman, false);
  assert.equal(result.queue, 'monitor');
  assert.equal(alert.status, 'new');
});

test('medium and above are sent to human review', () => {
  for (const severity of ['medium', 'high', 'critical']) {
    assert.equal(evaluateHumanTriage({ severity }).needsHuman, true);
  }
});

test('recurrence, network indicators, and cross-source evidence raise priority with reasons', () => {
  const result = evaluateHumanTriage(
    { severity: 'high', count: 8, description: 'Request to https://suspicious.example.test' },
    [{ source: 'identity' }, { source: 'cloud' }],
  );
  assert.equal(result.queue, 'urgent');
  assert.equal(result.needsHuman, true);
  assert.equal(result.reasons.length, 4);
  assert.ok(result.score <= 100);
});

test('unknown severities are bounded and get a useful explanation', () => {
  const result = evaluateHumanTriage({ severity: 'unmapped' });
  assert.equal(result.score, 20);
  assert.equal(result.queue, 'monitor');
  assert.ok(result.reasons.length > 0);
});
