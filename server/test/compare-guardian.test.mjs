import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { compareScans as compareClient } from '../../client/src/lib/compare.js';
import { compareScans as compareServer } from '../src/services/compare.js';

const here = path.dirname(fileURLToPath(import.meta.url));

// Finding factory. ruleId mirrors what the static-rule engine emits
// (server/src/services/scanner/agent/staticRules.js); dependency and AI
// findings carry none, like reports written before ruleIds existed.
const f = (overrides = {}) => ({
  title: 'Unsafe shell execution',
  category: 'Injection',
  file: 'src/app.c',
  severity: 'high',
  line: 10,
  ...overrides,
});

const ruleIds = (list) => list.map((x) => x.ruleId);
const titles = (list) => list.map((x) => x.title);

for (const [name, compareScans] of [['client', compareClient], ['server', compareServer]]) {
  test(`[${name}] finding only in the older scan is classified as fixed`, () => {
    const r = compareScans(
      { riskScore: 50, findings: [f({ ruleId: 'qnx-shell-exec' })] },
      { riskScore: 0, findings: [] },
    );
    assert.deepEqual(titles(r.fixed), ['Unsafe shell execution']);
    assert.equal(r.added.length, 0);
    assert.equal(r.remaining.length, 0);
  });

  test(`[${name}] finding only in the newer scan is classified as added`, () => {
    const r = compareScans(
      { riskScore: 0, findings: [] },
      { riskScore: 25, findings: [f({ title: 'Privileged hardware I/O access requested', ruleId: 'qnx-io-priv' })] },
    );
    assert.deepEqual(titles(r.added), ['Privileged hardware I/O access requested']);
    assert.equal(r.fixed.length, 0);
    assert.equal(r.remaining.length, 0);
  });

  test(`[${name}] finding in both scans is classified as remaining, ignoring line moves`, () => {
    const r = compareScans(
      { riskScore: 50, findings: [f({ ruleId: 'qnx-shell-exec', line: 10 })] },
      { riskScore: 50, findings: [f({ ruleId: 'qnx-shell-exec', line: 87 })] },
    );
    assert.equal(r.remaining.length, 1);
    assert.equal(r.added.length, 0);
    assert.equal(r.fixed.length, 0);
  });

  test(`[${name}] same ruleId with a changed title still matches`, () => {
    const r = compareScans(
      { findings: [f({ ruleId: 'qnx-shell-exec', title: 'Unsafe shell execution' })] },
      { findings: [f({ ruleId: 'qnx-shell-exec', title: 'Unsafe shell execution in C/C++' })] },
    );
    assert.equal(r.remaining.length, 1);
    assert.equal(r.added.length, 0);
    assert.equal(r.fixed.length, 0);
  });

  test(`[${name}] same ruleId with a changed line still matches`, () => {
    const r = compareScans(
      { findings: [f({ ruleId: 'qnx-shell-exec', line: 10 })] },
      { findings: [f({ ruleId: 'qnx-shell-exec', line: 240 })] },
    );
    assert.equal(r.remaining.length, 1);
    assert.equal(r.added.length, 0);
    assert.equal(r.fixed.length, 0);
  });

  test(`[${name}] different ruleIds with identical display text never match`, () => {
    const r = compareScans(
      { findings: [f({ ruleId: 'QNX-OLD-RULE' })] },
      { findings: [f({ ruleId: 'QNX-NEW-RULE' })] },
    );
    assert.deepEqual(ruleIds(r.fixed), ['QNX-OLD-RULE']);
    assert.deepEqual(ruleIds(r.added), ['QNX-NEW-RULE']);
    assert.equal(r.remaining.length, 0);
  });

  test(`[${name}] same ruleId matches across Windows and POSIX path spellings`, () => {
    const r = compareScans(
      { findings: [f({ ruleId: 'qnx-shell-exec', file: 'src\\app.c' })] },
      { findings: [f({ ruleId: 'qnx-shell-exec', file: 'src/app.c' })] },
    );
    assert.equal(r.remaining.length, 1);
    assert.equal(r.added.length, 0);
    assert.equal(r.fixed.length, 0);
  });

  test(`[${name}] legacy findings without ruleId still match by category/title/file`, () => {
    const { ruleId: _drop, ...legacy } = f();
    const r = compareScans(
      { riskScore: 50, findings: [{ ...legacy, line: 10 }] },
      { riskScore: 50, findings: [{ ...legacy, line: 87 }] },
    );
    assert.equal(r.remaining.length, 1);
    assert.equal(r.added.length, 0);
    assert.equal(r.fixed.length, 0);
  });

  test(`[${name}] mixed reports fall back to the legacy key when only one side has ruleId`, () => {
    const { ruleId: _drop, ...legacy } = f();
    const olderLegacyNewerRule = compareScans(
      { findings: [{ ...legacy }] },
      { findings: [f({ ruleId: 'qnx-shell-exec' })] },
    );
    assert.equal(olderLegacyNewerRule.remaining.length, 1);
    assert.equal(olderLegacyNewerRule.added.length, 0);
    assert.equal(olderLegacyNewerRule.fixed.length, 0);

    const olderRuleNewerLegacy = compareScans(
      { findings: [f({ ruleId: 'qnx-shell-exec' })] },
      { findings: [{ ...legacy }] },
    );
    assert.equal(olderRuleNewerLegacy.remaining.length, 1);
    assert.equal(olderRuleNewerLegacy.added.length, 0);
    assert.equal(olderRuleNewerLegacy.fixed.length, 0);
  });

  test(`[${name}] mixed fallback does not hide a genuine rule change`, () => {
    const { ruleId: _drop, ...legacy } = f();
    const r = compareScans(
      { findings: [{ ...legacy, title: 'Unrelated legacy finding' }] },
      { findings: [f({ ruleId: 'qnx-shell-exec' })] },
    );
    assert.equal(r.fixed.length, 1);
    assert.equal(r.added.length, 1);
    assert.equal(r.remaining.length, 0);
  });

  test(`[${name}] duplicate findings with the same key are matched one-to-one`, () => {
    const moreBefore = compareScans(
      { findings: [f({ ruleId: 'qnx-shell-exec' }), f({ ruleId: 'qnx-shell-exec' }), f({ ruleId: 'qnx-shell-exec' })] },
      { findings: [f({ ruleId: 'qnx-shell-exec' }), f({ ruleId: 'qnx-shell-exec' })] },
    );
    assert.equal(moreBefore.remaining.length, 2);
    assert.equal(moreBefore.fixed.length, 1);
    assert.equal(moreBefore.added.length, 0);

    const moreAfter = compareScans(
      { findings: [f({ ruleId: 'qnx-shell-exec' })] },
      { findings: [f({ ruleId: 'qnx-shell-exec' }), f({ ruleId: 'qnx-shell-exec' }), f({ ruleId: 'qnx-shell-exec' })] },
    );
    assert.equal(moreAfter.remaining.length, 1);
    assert.equal(moreAfter.added.length, 2);
    assert.equal(moreAfter.fixed.length, 0);
  });

  test(`[${name}] legacy duplicates keep the old count behavior`, () => {
    const { ruleId: _drop, ...legacy } = f();
    const r = compareScans(
      { findings: [{ ...legacy }, { ...legacy }] },
      { findings: [{ ...legacy }] },
    );
    assert.equal(r.fixed.length, 1);
    assert.equal(r.remaining.length, 1);
    assert.equal(r.added.length, 0);
  });
}

test('client and server comparator files remain byte-identical', () => {
  const norm = (p) => fs.readFileSync(p, 'utf8').replace(/\r\n/g, '\n');
  const a = norm(path.join(here, '..', 'src', 'services', 'compare.js'));
  const b = norm(path.join(here, '..', '..', 'client', 'src', 'lib', 'compare.js'));
  assert.equal(b, a, 'client/src/lib/compare.js differs from server/src/services/compare.js');
});
