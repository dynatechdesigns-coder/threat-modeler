import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { suggestFix } from '../../client/src/lib/fixes.js';

const rulesSrc = fs.readFileSync(new URL('../src/services/scanner/agent/staticRules.js', import.meta.url), 'utf8');
const qnxSrc = fs.readFileSync(new URL('../src/services/scanner/agent/qnxRules.js', import.meta.url), 'utf8');
const qnxSecpolSrc = fs.readFileSync(new URL('../src/services/scanner/agent/qnxSecpol.js', import.meta.url), 'utf8');
const infraSrc = fs.readFileSync(new URL('../src/services/scanner/agent/infraRules.js', import.meta.url), 'utf8');
const titles = [...new Set([...(rulesSrc + infraSrc + qnxSrc + qnxSecpolSrc).matchAll(/^\s+title: '([^']+)'/gm)].map((m) => m[1]))];

test('every built-in rule has a suggested fix', () => {
  assert.ok(titles.length > 25);
  const missing = titles.filter((t) => !['js', 'py', 'php', 'txt', 'c'].some((ext) => suggestFix({ title: t, file: `a.${ext}`, category: 'x' })));
  assert.deepEqual(missing, []);
});

test('picks the example for the file language', () => {
  const sql = { title: 'Possible SQL injection (query built from strings)', category: 'Injection' };
  assert.match(suggestFix({ ...sql, file: 'a.js' }).good, /\$1/);
  assert.match(suggestFix({ ...sql, file: 'a.py' }).good, /%s/);
  assert.match(suggestFix({ ...sql, file: 'a.php' }).good, /prepare/);
});

test('dependency findings become an npm command', () => {
  const f = suggestFix({ source: 'osv', category: 'Vulnerable Dependency', title: 'lodash@4.17.15: Prototype Pollution', recommendation: 'Upgrade lodash to 4.17.21 or later, then re-run your tests.' });
  assert.match(f.good, /npm install lodash@4\.17\.21/);
  assert.equal(suggestFix({ source: 'osv', title: 'x@1: y', recommendation: 'No fixed version.' }), null);
});

test('unknown findings return null and nothing crashes', () => {
  assert.equal(suggestFix({ title: 'Something new the AI found', category: 'Odd' }), null);
  assert.equal(suggestFix(null), null);
});


test('QNX findings have useful C/C++ remediation examples', () => {
  const scenarios = [
    ['qnx-shell-exec', 'Potentially unsafe shell execution in C/C++', /posix_spawn/],
    ['qnx-threadctl-io', 'Privileged hardware I/O access requested', /trusted|hardware service/i],
    ['qnx-ability-priv-grant', 'Broad ability-management privilege granted', /policy|abilities/i],
  ];
  for (const [ruleId, title, expected] of scenarios) {
    for (const ext of ['c', 'cpp', 'h', 'hpp']) {
      const fix = suggestFix({ ruleId, title, file: `src/module.${ext}`, category: 'Privilege Management' });
      assert.ok(fix, `${ruleId} missing for .${ext}`);
      assert.equal(fix.language, 'c');
      assert.match(fix.good, expected);
      assert.ok(fix.note.length > 40);
    }
  }
});

test('unknown C findings do not receive an unrelated QNX suggestion', () => {
  assert.equal(suggestFix({ title: 'Some arbitrary finding', file: 'x.c' }), null);
});

test('QNX policy findings have remediation examples', () => {
  const scenarios = [
    ['qnx-policy-unrestricted-attach', 'Security policy attaches a channel to the entire namespace', /Scope the attach/i],
    ['qnx-policy-wildcard-filetype', 'Security policy allows any file type', /file type/i],
    ['qnx-policy-unlocked-ability', 'Security policy leaves an ability unlocked', /unlock/i],
    ['qnx-policy-unbounded-range', 'Security policy grants an unbounded ability range', /Close the range/i],
  ];
  for (const [ruleId, title, expected] of scenarios) {
    const fix = suggestFix({ ruleId, title, file: 'policy.secpol', category: 'Privilege Management' });
    assert.ok(fix, `${ruleId} missing for .secpol`);
    assert.match(fix.note, expected);
    assert.ok(fix.good.length > 10);
    assert.ok(fix.note.length > 40);
  }
});

test('new QNX privilege rules have useful C/C++ remediation examples', () => {
  const scenarios = [
    ['qnx-threadctl-io-priv', 'Elevated hardware I/O privilege requested', /level-1|trusted/i],
    ['qnx-interrupt-attach', 'Hardware interrupt handler attached', /minimal|interrupt/i],
  ];
  for (const [ruleId, title, expected] of scenarios) {
    for (const ext of ['c', 'cpp', 'h', 'hpp']) {
      const fix = suggestFix({ ruleId, title, file: `src/module.${ext}`, category: 'Privilege Management' });
      assert.ok(fix, `${ruleId} missing for .${ext}`);
      assert.equal(fix.language, 'c');
      assert.match(fix.good, expected);
      assert.ok(fix.note.length > 40);
    }
  }
});
