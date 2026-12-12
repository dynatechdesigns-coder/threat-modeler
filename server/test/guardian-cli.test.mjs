import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFile } from 'node:child_process';

const serverDir = path.dirname(fileURLToPath(import.meta.url));
const bin = path.join(serverDir, '..', 'bin', 'guardian.mjs');
const actionDir = path.join(serverDir, '..', '..', 'action');

const run = (args, { cwd = serverDir } = {}) =>
  new Promise((resolve) => {
    execFile(process.execPath, [bin, ...args], { cwd, encoding: 'utf8' }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout, stderr });
    });
  });

test('scan flags the vulnerable privilege fixture (exit 2)', async () => {
  const r = await run(['scan', path.join(actionDir, 'guardian-privilege.c')]);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /qnx-threadctl-io-priv/);
  assert.match(r.stderr, /qnx-interrupt-attach/);
});

test('scan passes the fixed fixture (exit 0)', async () => {
  const r = await run(['scan', path.join(actionDir, 'guardian-privilege-fixed.c')]);
  assert.equal(r.code, 0);
  assert.match(r.stderr, /No findings/);
});

test('policy-check reports the four policy findings as JSON', async () => {
  const r = await run(['policy-check', path.join(actionDir, 'guardian-demo.secpol'), '--json']);
  assert.equal(r.code, 2);
  const out = JSON.parse(r.stdout);
  assert.deepEqual(
    out.findings.map((f) => f.ruleId).sort(),
    ['qnx-policy-unbounded-range', 'qnx-policy-unlocked-ability', 'qnx-policy-wildcard-filetype', 'qnx-policy-unrestricted-attach'].sort()
  );
});

// Workspace-local scratch (the OS temp dir may not be writable everywhere);
// every test removes its own directory afterwards.
const scratchRoot = path.join(serverDir, '.tmp-guardian-cli');
const mkScratch = (t) => {
  const dir = path.join(scratchRoot, `t-${Date.now()}-${Math.floor(Math.random() * 1e6)}`);
  fs.mkdirSync(dir, { recursive: true });
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
};

test('verify compares a fixed re-scan against a saved baseline', async (t) => {
  const dir = mkScratch(t);
  const baseline = path.join(dir, 'base.json');
  const s = await run(['scan', path.join(actionDir, 'guardian-privilege.c'), '--save-baseline', baseline]);
  assert.equal(s.code, 2);
  assert.ok(JSON.parse(fs.readFileSync(baseline, 'utf8')).findings.length > 0);
  const fixed = path.join(dir, 'guardian-privilege.c');
  fs.copyFileSync(path.join(actionDir, 'guardian-privilege-fixed.c'), fixed);
  const v = await run(['verify', fixed, '--baseline', baseline]);
  assert.equal(v.code, 0);
  assert.match(v.stderr, /Fixed +2/);
  assert.match(v.stderr, /Remaining +0/);
  assert.match(v.stderr, /New +0/);
});

test('verify rejects inputs that yield no scannable sources', async (t) => {
  const dir = mkScratch(t);
  const baseline = path.join(dir, 'base.json');
  const scan = await run(['scan', path.join(actionDir, 'guardian-privilege.c'), '--save-baseline', baseline]);
  assert.equal(scan.code, 2);

  const markdown = path.join(dir, 'README.md');
  const empty = path.join(dir, 'empty');
  const oversized = path.join(dir, 'oversized.c');
  const testSource = path.join(dir, 'driver.test.c');
  const invalidZip = path.join(dir, 'invalid.zip');
  fs.writeFileSync(markdown, '# Driver\n');
  fs.mkdirSync(empty);
  fs.writeFileSync(oversized, `/* ${'x'.repeat(400 * 1024)} */\n`);
  fs.writeFileSync(testSource, 'int main(void) { return 0; }\n');
  fs.writeFileSync(invalidZip, 'invalid ZIP data');

  for (const [name, paths] of [
    ['Markdown only', [markdown]],
    ['empty directory', [empty]],
    ['all files skipped', [oversized, testSource]],
    ['unreadable archive contents', [invalidZip]],
  ]) {
    await t.test(name, async () => {
      const v = await run(['verify', ...paths, '--baseline', baseline, '--json']);
      assert.equal(v.code, 1);
      assert.equal(v.stdout, '');
      assert.match(v.stderr, /Cannot verify: no scannable source files were loaded/);
      assert.doesNotMatch(v.stderr, /Fixed:/);
    });
  }
});

test('verify compares a scannable fixed fixture alongside unsupported and skipped inputs', async (t) => {
  const dir = mkScratch(t);
  const baseline = path.join(dir, 'base.json');
  const markdown = path.join(dir, 'README.md');
  const testSource = path.join(dir, 'driver.test.c');
  fs.writeFileSync(markdown, '# Driver\n');
  fs.writeFileSync(testSource, 'int main(void) { return 0; }\n');
  const scan = await run(['scan', path.join(actionDir, 'guardian-privilege.c'), '--save-baseline', baseline]);
  assert.equal(scan.code, 2);

  const fixed = path.join(dir, 'guardian-privilege.c');
  fs.copyFileSync(path.join(actionDir, 'guardian-privilege-fixed.c'), fixed);
  const v = await run(['verify', markdown, testSource, fixed, '--baseline', baseline, '--json']);
  assert.equal(v.code, 0);
  const { fixed: fixedCount, remaining, added } = JSON.parse(v.stdout);
  assert.deepEqual({ fixed: fixedCount, remaining, added }, { fixed: 2, remaining: 0, added: 0 });
  assert.match(v.stderr, /Files skipped during analysis: 1/);
});

test('CLI correlates full project paths and treats missing policy evidence as not verifiable', async (t) => {
  const dir = mkScratch(t);
  const baseline = path.join(dir, 'baseline.json');
  const before = path.join(actionDir, 'qnx-correlation', 'before');
  const after = path.join(actionDir, 'qnx-correlation', 'after');
  const id = 'qnx-policy-io-broader-than-request';
  const scan = await run(['scan', before, '--save-baseline', baseline, '--json']);
  assert.equal(scan.code, 2);
  const finding = JSON.parse(scan.stdout).findings.find((item) => item.ruleId === id);
  assert.equal(finding.file, 'src/driver.c');
  assert.equal(finding.line, 4);
  assert.equal(finding.qnxEvidence.policyFile, 'policy/driver.secpol');
  assert.equal(finding.qnxEvidence.policyLine, 5);

  const verified = await run(['verify', after, '--baseline', baseline, '--json']);
  assert.equal(verified.code, 2);
  const verifiedResult = JSON.parse(verified.stdout);
  assert.deepEqual(verifiedResult.fixedFindings.map((item) => item.ruleId), [id]);
  assert.equal(verifiedResult.remaining, 1);
  assert.equal(verifiedResult.notVerifiable, 0);

  fs.cpSync(after, path.join(dir, 'partial'), { recursive: true, filter: (item) => !item.endsWith('.secpol') });
  const partial = await run(['verify', path.join(dir, 'partial'), '--baseline', baseline, '--json']);
  assert.equal(partial.code, 2);
  const partialResult = JSON.parse(partial.stdout);
  assert.equal(partialResult.fixed, 0);
  assert.deepEqual(partialResult.notVerifiableFindings.map((item) => item.ruleId), [id]);
});

test('CLI keeps same basenames in different directories distinct and rejects partial verification', async (t) => {
  const dir = mkScratch(t);
  const baseline = path.join(dir, 'baseline.json');
  const before = path.join(dir, 'before');
  const after = path.join(dir, 'after');
  for (const root of [before, after]) fs.mkdirSync(path.join(root, 'sensor'), { recursive: true });
  fs.mkdirSync(path.join(before, 'logger'));
  for (const subdir of ['sensor', 'logger']) {
    fs.copyFileSync(path.join(actionDir, 'guardian-ability.c'), path.join(before, subdir, 'driver.c'));
  }
  fs.copyFileSync(path.join(actionDir, 'guardian-ability-fixed.c'), path.join(after, 'sensor', 'driver.c'));
  const scan = await run(['scan', before, '--save-baseline', baseline]);
  assert.equal(scan.code, 2);
  const result = await run(['verify', after, '--baseline', baseline, '--json']);
  assert.equal(result.code, 2);
  const verification = JSON.parse(result.stdout);
  assert.deepEqual(verification.fixedFindings.map((item) => item.file), ['sensor/driver.c']);
  assert.deepEqual(verification.notVerifiableFindings.map((item) => item.file), ['logger/driver.c']);
});

test('verify fails when issues remain', async (t) => {
  const dir = mkScratch(t);
  const baseline = path.join(dir, 'base.json');
  await run(['scan', path.join(actionDir, 'guardian-ability.c'), '--save-baseline', baseline]);
  const v = await run(['verify', path.join(actionDir, 'guardian-ability.c'), '--baseline', baseline]);
  assert.equal(v.code, 2);
  assert.match(v.stderr, /Remaining +1/);
});

test('scan handles directories, multiple paths, and spaces in names', async (t) => {
  const dir = mkScratch(t);
  fs.writeFileSync(path.join(dir, 'ok file.c'), 'int main(void) { return 0; }\n');
  fs.writeFileSync(path.join(dir, 'bad file.c'), 'int f() { system("x"); return 0; }\n');
  const r = await run(['scan', dir]);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /qnx-shell-exec/);
  const r2 = await run(['scan', path.join(dir, 'ok file.c'), path.join(dir, 'bad file.c')]);
  assert.equal(r2.code, 2);
});

test('scan ingests zip archives without executing them', async () => {
  const zip = path.join(serverDir, 'fixtures', 'vulnerable-app.zip');
  const r = await run(['scan', zip]);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /- \[/);
});

test('verify refuses malformed baseline files', async () => {
  const r = await run(['verify', path.join(actionDir, 'guardian-test.c'), '--baseline', fileURLToPath(import.meta.url)]);
  assert.equal(r.code, 1);
});

test('verify does not confirm fixes against a legacy baseline without path coverage', async (t) => {
  const dir = mkScratch(t);
  const baseline = path.join(dir, 'legacy.json');
  const corrected = path.join(dir, 'guardian-ability.c');
  fs.copyFileSync(path.join(actionDir, 'guardian-ability-fixed.c'), corrected);
  const scan = await run(['scan', path.join(actionDir, 'guardian-ability.c'), '--json']);
  assert.equal(scan.code, 2);
  fs.writeFileSync(baseline, scan.stdout);
  const result = await run(['verify', corrected, '--baseline', baseline, '--json']);
  assert.equal(result.code, 2);
  assert.equal(JSON.parse(result.stdout).notVerifiable, 1);
});

test('oversized files are skipped with a warning, not scanned', async (t) => {
  const dir = mkScratch(t);
  const big = path.join(dir, 'big.c');
  fs.writeFileSync(big, `/* ${'x'.repeat(400 * 1024)} */\n`);
  const r = await run(['scan', big]);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /Files skipped during analysis: 1/);
});

test('JSON output parses cleanly with diagnostics on stderr', async () => {
  const r = await run(['policy-check', path.join(actionDir, 'guardian-demo.secpol'), '--json']);
  assert.equal(r.code, 2);
  const out = JSON.parse(r.stdout);
  assert.equal(out.findings.length, 4);
  assert.ok(!r.stdout.includes('[guardian]'));
});

test('scan refuses unknown commands and missing paths', async () => {
  const r = await run(['frobnicate']);
  assert.equal(r.code, 1);
  const r2 = await run(['scan', path.join(actionDir, 'does-not-exist.c')]);
  assert.equal(r2.code, 1);
});

test('sdk reports tool availability without claiming validation', async () => {
  const r = await run(['sdk']);
  assert.match(r.stderr, /qcc \(QNX SDP 8\.0 C\/C\+\+ compiler\): /);
  assert.match(r.stderr, /secpolcompile \(QNX policy compiler\): /);
  assert.ok([0, 2].includes(r.code));
});

test('sdk compile refuses unknown targets without touching a toolchain', async () => {
  const r = await run(['sdk', '--compile', path.join(actionDir, 'guardian-privilege.c'), '--target', 'gcc_evil']);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /Refusing unknown QNX target/);
});

test('sdk compile refuses non-C inputs', async () => {
  const r = await run(['sdk', '--compile', path.join(actionDir, 'guardian-demo.secpol')]);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /Refusing non-C\/C\+\+ input/);
});
