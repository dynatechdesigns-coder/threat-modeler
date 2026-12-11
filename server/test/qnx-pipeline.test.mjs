import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadSources } from '../src/services/scanner/agent/fileLoader.js';
import { runStaticRules } from '../src/services/scanner/agent/staticRules.js';
import { compareScans, compareVerifiedScans } from '../src/services/compare.js';
import { createAgentScanner } from '../src/services/scanner/agent/index.js';

const serverDir = path.dirname(fileURLToPath(import.meta.url));
const actionDir = path.join(serverDir, '..', '..', 'action');
const readFixture = (name) => fs.readFileSync(path.join(actionDir, name), 'utf8');

// Quick Scan + Fix & Verify at the pipeline level (no database): files load,
// rules run, and the re-scan compares against its baseline by rule identity.
async function scanFiles(entries) {
  const byKey = new Map(entries.map(([key, name, content]) => [key, Buffer.from(content, 'utf8')]));
  const files = entries.map(([key, name]) => ({ key, originalName: name, storage: 'local' }));
  const { sources } = await loadSources({ files, readFile: async (key) => byKey.get(key) });
  return runStaticRules(sources);
}

test('.c and .secpol uploads both reach the scanner', async () => {
  const { sources } = await loadSources({
    files: [
      { key: 'a', originalName: 'drv.c', storage: 'local' },
      { key: 'b', originalName: 'policy.secpol', storage: 'local' },
    ],
    readFile: async (key) => Buffer.from(key === 'a' ? 'system(x);' : 'allow_attach a_t /...;\n'),
  });
  assert.deepEqual(sources.map((s) => s.ext).sort(), ['c', 'secpol']);
});

test('verify flow: fixed re-scan marks baseline findings fixed, adds none', async () => {
  const baseline = await scanFiles([['k1', 'guardian-privilege.c', readFixture('guardian-privilege.c')]]);
  assert.equal(baseline.filter((f) => f.ruleId.startsWith('qnx-')).length, 2);
  const rescan = await scanFiles([['k2', 'guardian-privilege-fixed.c', readFixture('guardian-privilege-fixed.c')]]);
  const out = compareScans({ findings: baseline }, { findings: rescan });
  assert.equal(out.fixed.length, 2);
  assert.equal(out.added.length, 0);
  assert.equal(out.remaining.length, 0);
});

test('verify flow: policy re-scan marks baseline findings fixed, adds none', async () => {
  const baseline = await scanFiles([['k1', 'guardian-demo.secpol', readFixture('guardian-demo.secpol')]]);
  assert.equal(baseline.length, 4);
  const rescan = await scanFiles([['k2', 'guardian-demo-fixed.secpol', readFixture('guardian-demo-fixed.secpol')]]);
  const out = compareScans({ findings: baseline }, { findings: rescan });
  assert.equal(out.fixed.length, 4);
  assert.equal(out.added.length, 0);
  assert.equal(out.remaining.length, 0);
});

test('partial fix in the same file: one fixed, one remaining, none added', async () => {
  const before = 'int f() {\n  system(cmd);\n  ThreadCtl(_NTO_TCTL_IO, 0);\n  return 0;\n}\n';
  const after = 'int f() {\n  ThreadCtl(_NTO_TCTL_IO, 0);\n  return 0;\n}\n';
  const out = compareScans(
    { findings: await scanFiles([['k1', 'drv.c', before]]) },
    { findings: await scanFiles([['k2', 'drv.c', after]]) }
  );
  assert.equal(out.fixed.length, 1);
  assert.equal(out.fixed[0].ruleId, 'qnx-shell-exec');
  assert.equal(out.remaining.length, 1);
  assert.equal(out.remaining[0].ruleId, 'qnx-threadctl-io');
  assert.equal(out.added.length, 0);
});

test('original two-finding demo still compares 2 fixed, 0 new', async () => {
  const baseline = await scanFiles([['k1', 'guardian-test.c', readFixture('guardian-test.c')]]);
  assert.equal(baseline.filter((f) => f.ruleId.startsWith('qnx-')).length, 2);
  const rescan = await scanFiles([['k2', 'guardian-test-fixed.c', readFixture('guardian-test-fixed.c')]]);
  const out = compareScans({ findings: baseline }, { findings: rescan });
  assert.equal(out.fixed.length, 2);
  assert.equal(out.added.length, 0);
  assert.equal(out.remaining.length, 0);
});

const agent = createAgentScanner({ fetchImpl: async () => { throw new Error('Unexpected network request'); } });

async function webScan(entries) {
  const files = entries.map(([originalName], key) => ({ originalName, key }));
  const result = await agent.scan({ files, readFile: async (key) => Buffer.from(entries[key][1]), ai: false });
  return { status: 'completed', ...result };
}

test('web verification keeps a dependency-only scan but cannot verify a QNX source baseline', async () => {
  const baseline = await webScan([['driver.c', readFixture('guardian-privilege.c')]]);
  const rescan = await webScan([['package.json', '{}']]);
  assert.deepEqual(rescan.ruleCoverage, []);
  assert.deepEqual(rescan.findings, []);
  assert.equal(compareScans(baseline, rescan).fixed.length, 2);
  const verification = compareVerifiedScans(baseline, rescan);
  assert.equal(verification.fixed.length, 0);
  assert.deepEqual(verification.notVerifiable, baseline.findings);
});

test('web verification distinguishes fixed, still open, newly reported and unverified findings', async () => {
  const flagged = readFixture('guardian-ability.c');
  const clean = readFixture('guardian-ability-fixed.c');
  const baseline = await webScan(['fixed.c', 'open.c', 'missing.c', 'skipped.c', 'duplicate.c'].map((name) => [name, flagged]));
  const rescan = await webScan([
    ['fixed.c', clean], ['open.c', flagged], ['new.c', flagged], ['renamed.c', clean],
    ['skipped.c', Buffer.alloc(400 * 1024, 32)], ['duplicate.c', clean], ['duplicate.c', clean],
  ]);
  const verification = compareVerifiedScans(baseline, rescan);
  assert.deepEqual(verification.fixed.map((f) => f.file), ['fixed.c']);
  assert.deepEqual(verification.remaining.map((f) => f.file), ['open.c']);
  assert.deepEqual(verification.added.map((f) => f.file), ['new.c']);
  assert.deepEqual(verification.notVerifiable.map((f) => f.file), ['duplicate.c', 'missing.c', 'skipped.c']);
});

test('web verification does not infer fix coverage from legacy reports, AI, OSV or failed scans', async () => {
  const baseline = await webScan([['driver.c', readFixture('guardian-ability.c')]]);
  baseline.findings.push(
    { title: 'AI finding', source: 'ai', file: 'driver.c', severity: 'low' },
    { title: 'Advisory', source: 'osv', file: 'package.json', severity: 'low' },
  );
  const rescan = await webScan([['driver.c', readFixture('guardian-ability-fixed.c')], ['package.json', '{}']]);
  const verification = compareVerifiedScans(baseline, rescan);
  assert.equal(verification.fixed.length, 1);
  assert.deepEqual(verification.notVerifiable.map((f) => f.source), ['ai', 'osv']);
  assert.equal(compareVerifiedScans(baseline, { ...rescan, ruleCoverage: undefined }).notVerifiable.length, 3);
  assert.equal(compareVerifiedScans(baseline, { ...rescan, status: 'failed' }), null);
});
