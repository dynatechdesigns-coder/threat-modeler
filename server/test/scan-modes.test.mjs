import test from 'node:test';
import assert from 'node:assert/strict';
import { resolveScanMode, resolveBaseline } from '../src/controllers/upload.controller.js';
import { resolveScanAi } from '../src/services/scanRunner.js';
import { effectivePlan } from '../src/services/plans.js';
import { createAgentScanner } from '../src/services/scanner/agent/index.js';

// Plans through the real plan logic (billing on): a user with no billing
// period is Free (no AI), a user with a current Pro period gets AI.
const billed = (billing) => (user) => effectivePlan(user, { billingEnabled: true, adminEmails: [] });
const freeUser = { billing: {} };
const proUser = { billing: { tier: 'pro', status: 'active', currentPeriodEnd: new Date(Date.now() + 30 * 864e5) } };

test('scan mode validation: omitted or blank means deep', () => {
  assert.equal(resolveScanMode(undefined), 'deep');
  assert.equal(resolveScanMode(null), 'deep');
  assert.equal(resolveScanMode(''), 'deep');
  assert.equal(resolveScanMode('   '), 'deep');
});

test('scan mode validation: quick and deep are accepted', () => {
  assert.equal(resolveScanMode('quick'), 'quick');
  assert.equal(resolveScanMode('deep'), 'deep');
  assert.equal(resolveScanMode('  quick  '), 'quick');
});

test('scan mode validation: anything else is a 400', () => {
  for (const bad of ['turbo', 'QUICK', 'Deep', 'quick,deep', 1, true, {}, ['quick']]) {
    assert.throws(() => resolveScanMode(bad), (err) => err.statusCode === 400, `mode ${JSON.stringify(bad)}`);
  }
});

test('Quick + Pro plan: AI disabled', () => {
  assert.equal(resolveScanAi({ mode: 'quick' }, proUser, billed()), false);
});

test('Quick + Free plan: AI disabled', () => {
  assert.equal(resolveScanAi({ mode: 'quick' }, freeUser, billed()), false);
});

test('Deep + Pro plan: AI enabled', () => {
  assert.equal(resolveScanAi({ mode: 'deep' }, proUser, billed()), true);
});

test('Deep + Free plan: AI stays disabled (no unauthorized AI access)', () => {
  assert.equal(resolveScanAi({ mode: 'deep' }, freeUser, billed()), false);
});

test('Missing mode behaves exactly as before (legacy Deep)', () => {
  assert.equal(resolveScanAi({}, proUser, billed()), true);
  assert.equal(resolveScanAi({ mode: undefined }, freeUser, billed()), false);
  assert.equal(resolveScanAi({ mode: 'deep' }, null, () => { throw new Error('plan must not be consulted'); }), true);
  assert.equal(resolveScanAi(undefined, null, () => { throw new Error('plan must not be consulted'); }), true);
});

test('baseline association parsing is unchanged beside scan mode', async () => {
  const finder = async () => ({ _id: 'base1', status: 'completed' });
  assert.equal(await resolveBaseline('  ', 'user1', finder), undefined);
  assert.equal(resolveScanMode('quick'), 'quick');
  await assert.rejects(resolveBaseline('not-an-id', 'user1', finder), (err) => err.statusCode === 400);
});

const cFile = (code) => ({ path: 'main.c', ext: 'c', content: code, lines: code.split('\n') });

// Quick scans must never reach an AI provider, even with a key configured:
// any network attempt throws here.
test('Quick scan produces rules findings and a local summary with no AI calls', async () => {
  const code = '#include <stdlib.h>\nint main() {\n  system("ls");\n  return 0;\n}';
  const scanner = createAgentScanner({
    config: { apiKey: 'key', model: 'model', osvEnabled: false },
    fetchImpl: () => { throw new Error('network call attempted'); },
  });
  const result = await scanner.scan({
    files: [{ originalName: 'main.c', key: 'k', storage: 'local' }],
    readFile: async () => Buffer.from(code, 'utf8'),
    ai: false,
  });
  assert.ok(result.findings.some((f) => f.ruleId === 'qnx-shell-exec' && f.source === 'rule'));
  assert.equal(result.aiSummary.source, 'rules');
});

test('Quick scan still runs applicable OSV dependency checks', async () => {
  const pkg = JSON.stringify({ dependencies: { lodash: '4.17.15' } });
  const stubFetch = async (url, opts = {}) => {
    const ok = (data) => ({ ok: true, status: 200, json: async () => data, text: async () => JSON.stringify(data) });
    if (String(url).endsWith('/querybatch')) return ok({ results: [{ vulns: [] }] });
    throw new Error(`unexpected network call to ${url}`);
  };
  const scanner = createAgentScanner({ config: { apiKey: '', osvEnabled: true }, fetchImpl: stubFetch });
  const result = await scanner.scan({
    files: [
      { originalName: 'package.json', key: 'p', storage: 'local' },
      { originalName: 'main.c', key: 'c', storage: 'local' },
    ],
    readFile: async (key) => Buffer.from(key === 'p' ? pkg : 'int main() { return 0; }', 'utf8'),
    ai: false,
  });
  assert.ok(Array.isArray(result.findings));
  assert.equal(result.aiSummary.source, 'rules');
});
