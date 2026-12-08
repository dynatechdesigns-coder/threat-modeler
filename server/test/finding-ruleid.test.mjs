import test from 'node:test';
import assert from 'node:assert/strict';
import { ScanReport } from '../src/models/ScanReport.js';
import { compareScans } from '../src/services/compare.js';

// Mirrors what runStaticRules() emits for the QNX ThreadCtl rule
// (server/src/services/scanner/agent/staticRules.js).
const qnxFinding = () => ({
  title: 'Privileged hardware I/O access requested',
  ruleId: 'qnx-threadctl-io',
  severity: 'medium',
  category: 'Privilege Management',
  description: 'ThreadCtl() with the _NTO_TCTL_IO command requests I/O privilege.',
  file: 'src/io.c',
  line: 3,
  cwe: 'CWE-250',
  recommendation: 'Apply least privilege.',
  snippet: '3|   ThreadCtl(_NTO_TCTL_IO, 0);',
  source: 'rule',
});

test('findingSchema carries a ruleId path, so saves and updateOne keep it', () => {
  const ruleIdPath = ScanReport.schema.path('findings').schema.path('ruleId');
  assert.ok(ruleIdPath, 'findings schema has no ruleId path');
  assert.equal(ruleIdPath.instance, 'String');
});

test('qnx-threadctl-io retains its ruleId when cast into a ScanReport document', async () => {
  const doc = new ScanReport({ name: 'probe', findings: [qnxFinding()] });
  await doc.validate();
  assert.equal(doc.toObject().findings[0].ruleId, 'qnx-threadctl-io');
});

test('persisted-shape findings compare by ruleId, not display text', () => {
  const older = new ScanReport({ name: 'old', findings: [qnxFinding()] });
  const newer = new ScanReport({
    name: 'new',
    findings: [{ ...qnxFinding(), title: 'Privileged hardware I/O access requested (renamed)', line: 40 }],
  });
  const r = compareScans(older.toObject(), newer.toObject());
  assert.equal(r.remaining.length, 1);
  assert.equal(r.added.length, 0);
  assert.equal(r.fixed.length, 0);
});

test('old findings without ruleId still validate and compare by legacy key', async () => {
  const { ruleId: _drop, ...legacy } = qnxFinding();
  const doc = new ScanReport({ name: 'old', findings: [{ ...legacy }] });
  await doc.validate();
  const stored = doc.toObject().findings[0];
  assert.equal(stored.ruleId, ''); // schema default fills the missing path
  const r = compareScans({ findings: [stored] }, { findings: [{ ...legacy, line: 99 }] });
  assert.equal(r.remaining.length, 1);
  assert.equal(r.added.length, 0);
  assert.equal(r.fixed.length, 0);
});
