import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadSources } from '../src/services/scanner/agent/fileLoader.js';
import { runStaticRules } from '../src/services/scanner/agent/staticRules.js';
import { compareScans, compareVerifiedScans } from '../src/services/compare.js';
import { createAgentScanner } from '../src/services/scanner/agent/index.js';
import { ScanReport } from '../src/models/ScanReport.js';
import { publicReport } from '../src/services/share.js';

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

const CORRELATION_ID = 'qnx-policy-io-broader-than-request';
const correlationFiles = (version) => ['guardian-qnx.json', 'src/driver.c', 'policy/driver.secpol']
  .map((name) => [name, readFixture(`qnx-correlation/${version}/${name}`)]);
const correlations = (report) => report.findings.filter((finding) => finding.ruleId === CORRELATION_ID);

test('web reports carry the declared type and evidence from both source and policy', async () => {
  const before = await webScan(correlationFiles('before'));
  const [finding] = correlations(before);
  assert.equal(finding.file, 'src/driver.c');
  assert.equal(finding.line, 4);
  assert.deepEqual(finding.qnxEvidence, { policyFile: 'policy/driver.secpol', policyLine: 5, mappingFile: 'guardian-qnx.json', processType: 'sensor_t', confidence: 'high' });
  const stored = new ScanReport({ ...before, name: 'QNX fixture report' });
  for (const report of [stored.toJSON(), publicReport(stored)]) {
    const exported = report.findings.find((item) => item.qnxEvidence);
    assert.equal(exported.file, finding.file);
    assert.equal(exported.line, finding.line);
    assert.deepEqual(exported.qnxEvidence, finding.qnxEvidence);
  }
  const after = await webScan(correlationFiles('after'));
  assert.deepEqual(correlations(after), []);
  assert.deepEqual(compareVerifiedScans(before, after).fixed, [finding]);
});

test('web correlation declines missing, ambiguous, unrelated or unsupported policy evidence', async (t) => {
  const [mapping, source, policy] = correlationFiles('before');
  const baseline = await webScan([mapping, source, policy]);
  for (const [label, entries] of [
    ['no mapping', [source, policy]],
    ['missing policy', [mapping, source]],
    ['duplicate source path', [mapping, source, source, policy]],
    ['equivalent path spelling', [mapping, source, ['src/./driver.c', source[1]], policy]],
    ['duplicate policy path', [mapping, source, policy, policy]],
    ['duplicate project map', [mapping, mapping, source, policy]],
    ['unrelated policy at mapped path', [mapping, source, [policy[0], readFixture('qnx-correlation/unrelated/policy/driver.secpol')]]],
    ['policy in a different project with same basename', [mapping, source, [`elsewhere/${policy[0]}`, policy[1]]]],
    ['relative path cannot escape the project map directory', [[`project/${mapping[0]}`, mapping[1].replace(policy[0], `../${policy[0]}`)], [`project/${source[0]}`, source[1]], policy]],
    ['duplicate binding', [[mapping[0], JSON.stringify({ bindings: Array(2).fill(JSON.parse(mapping[1]).bindings[0]) })], source, policy]],
    ['ambiguous grant', [mapping, source, [policy[0], `${policy[1]}\nallow sensor_t self:ability { io:0 };`]]],
    ['commented-out grant', [mapping, source, [policy[0], policy[1].replace('io:0-1', '# io:0-1')]]],
  ]) {
    await t.test(label, async () => {
      const rescan = await webScan(entries);
      assert.deepEqual(correlations(rescan), []);
      const compared = compareVerifiedScans(baseline, rescan);
      assert.deepEqual(compared.fixed, []);
      assert.deepEqual(correlations({ findings: compared.notVerifiable }), correlations(baseline));
    });
  }
});

// Minimal stored ZIP for exercising archive boundaries without an OS zip tool.
function storedZip(entries) {
  const local = [];
  const directory = [];
  let offset = 0;
  for (const [path, content] of entries) {
    const name = Buffer.from(path);
    const bytes = Buffer.from(content);
    let crc = 0xffffffff;
    for (const byte of bytes) {
      crc ^= byte;
      for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
    const header = Buffer.alloc(30);
    header.writeUInt32LE(0x04034b50);
    header.writeUInt16LE(20, 4);
    header.writeUInt32LE(~crc >>> 0, 14);
    header.writeUInt32LE(bytes.length, 18);
    header.writeUInt32LE(bytes.length, 22);
    header.writeUInt16LE(name.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50);
    central.writeUInt16LE(20, 4);
    header.copy(central, 6, 4, 30);
    central.writeUInt32LE(offset, 42);
    directory.push(central, name);
    local.push(header, name, bytes);
    offset += header.length + name.length + bytes.length;
  }
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(Buffer.concat(directory).length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, ...directory, end]);
}

test('ZIP ingestion preserves full paths and never joins evidence across archive boundaries', async () => {
  const [mapping, source, policy] = correlationFiles('before');
  const complete = await webScan([['project.zip', storedZip([mapping, source, policy, ['helpers/driver.c', source[1]]])]]);
  assert.deepEqual(correlations(complete).map((finding) => finding.file), ['src/driver.c']);
  const split = await webScan([['project.zip', storedZip([mapping, source])], ['separate.zip', storedZip([policy])]]);
  assert.deepEqual(correlations(split), []);
});

test('ZIP intake distinguishes excluded archive entries from skipped candidate files', async () => {
  const zip = storedZip([
    ['src/driver.c', 'int main(void) { return 0; }\n'],
    ['README.md', 'not a source input'],
    ['node_modules/ignored.js', 'const n = 1;'],
    ['too-large-for-zip.js', Buffer.alloc(2 * 1024 * 1024 + 1, 32)],
    ['too-large-for-analysis.js', Buffer.alloc(310 * 1024, 32)],
    ['driver.test.js', 'const n = 1;'],
    ['binary.js', Buffer.alloc(10)],
  ]);
  const logs = [];
  const loaded = await loadSources({
    files: [{ originalName: 'project.zip', key: 'zip' }],
    readFile: async () => zip,
    log: (message) => logs.push(message),
  });
  assert.deepEqual(loaded.sources.map((source) => source.path), ['src/driver.c']);
  assert.deepEqual(loaded.intake, { excludedEntries: 3, skippedFiles: 3 });
  assert.match(logs.join('\n'), /Excluded 1 archive entry in project\.zip/);
});
