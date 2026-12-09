import test from 'node:test';
import assert from 'node:assert/strict';
import { runStaticRules } from '../src/services/scanner/agent/staticRules.js';

const src = (path, code) => ({ path, ext: 'secpol', content: code, lines: code.split('\n') });
const ids = (code) => runStaticRules([src('policy.secpol', code)]).map((f) => f.ruleId);
const findingsFor = (ruleId, code) =>
  runStaticRules([src('policy.secpol', code)]).filter((f) => f.ruleId === ruleId);

const BLOCK = (inner) => ['type demo_t;', '', 'allow demo_t self:ability {', ...inner, '};'].join('\n');

test('unrestricted namespace attach is flagged', () => {
  const findings = findingsFor('qnx-policy-unrestricted-attach', 'type a_t;\nallow_attach a_t /...;\n');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 2);
  assert.equal(findings[0].cwe, 'CWE-732');
});

test('scoped attaches and channel rules are not flagged', () => {
  assert.deepEqual(ids('type a_t;\ntype s_t;\nallow_attach a_t /dev/sensor s_t;\n'), []);
  assert.deepEqual(ids('allow a_t s_t:channel connect;\n'), []);
  assert.deepEqual(ids('# allow_attach a_t /...;\n'), []);
});

test('wildcard file-type attach is flagged', () => {
  assert.equal(findingsFor('qnx-policy-wildcard-filetype', 'allow_attach a_t *;\n').length, 1);
});

test('unlock inside an ability block is flagged with its location', () => {
  const findings = findingsFor('qnx-policy-unlocked-ability', BLOCK(['    mem_phys:0x1200000-0x24000000', '    unlock']));
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 5);
});

test('unlock outside an ability block is not flagged', () => {
  assert.deepEqual(findingsFor('qnx-policy-unlocked-ability', 'type unlock_t;\n'), []);
  assert.deepEqual(findingsFor('qnx-policy-unlocked-ability', '# unlock\n'), []);
});

test('open-ended numeric ranges are flagged; named ranges are not', () => {
  assert.equal(findingsFor('qnx-policy-unbounded-range', BLOCK(['    setuid:96-'])).length, 1);
  assert.equal(findingsFor('qnx-policy-unbounded-range', BLOCK(['    setuid:96-99'])).length, 0);
  assert.equal(findingsFor('qnx-policy-unbounded-range', BLOCK(['    setuid:gpu_mem'])).length, 0);
  assert.equal(findingsFor('qnx-policy-unbounded-range', BLOCK(['    nonroot', '    mem_phys:1024-4096'])).length, 0);
});

test('demo fixture guardian-demo.secpol triggers the expected findings', async () => {
  const { readFile } = await import('node:fs/promises');
  const code = await readFile(new URL('../../action/guardian-demo.secpol', import.meta.url), 'utf8');
  const found = runStaticRules([{ path: 'guardian-demo.secpol', ext: 'secpol', content: code, lines: code.split('\n') }]);
  assert.deepEqual(
    found.map((f) => f.ruleId).sort(),
    ['qnx-policy-unbounded-range', 'qnx-policy-unlocked-ability', 'qnx-policy-wildcard-filetype', 'qnx-policy-unrestricted-attach'].sort()
  );
});

test('demo fixture guardian-demo-fixed.secpol triggers no findings', async () => {
  const { readFile } = await import('node:fs/promises');
  const code = await readFile(new URL('../../action/guardian-demo-fixed.secpol', import.meta.url), 'utf8');
  const found = runStaticRules([{ path: 'guardian-demo-fixed.secpol', ext: 'secpol', content: code, lines: code.split('\n') }]);
  assert.deepEqual(found, []);
});
