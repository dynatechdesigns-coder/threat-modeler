import test from 'node:test';
import assert from 'node:assert/strict';
import { runStaticRules } from '../src/services/scanner/agent/staticRules.js';

const src = (path, code) => {
  const ext = path.split('.').pop();
  return { path, ext, content: code, lines: code.split('\n') };
};
const ids = (path, code) => runStaticRules([src(path, code)]).map((f) => f.ruleId);
const findingsFor = (path, code) => runStaticRules([src(path, code)]).filter((f) => f.ruleId === 'qnx-shell-exec');

test('system(cmd) in a C file is flagged', () => {
  const findings = findingsFor('main.c', '#include <stdlib.h>\nint main() {\n  system(cmd);\n  return 0;\n}');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'medium');
  assert.equal(findings[0].cwe, 'CWE-78');
  assert.equal(findings[0].line, 3);
});

test('popen(cmd, "r") in a C++ file is flagged', () => {
  const findings = findingsFor('proc.cpp', '#include <cstdio>\nvoid run() {\n  FILE *p = popen(cmd, "r");\n}');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 3);
});

test('commented-out calls are not flagged', () => {
  assert.deepEqual(ids('main.c', '// system(cmd);'), []);
  assert.deepEqual(ids('main.c', '/* popen(cmd, "r"); */'), []);
  assert.deepEqual(ids('main.h', '#include <stdlib.h>\n// system(cmd);'), []);
});

test('similarly named functions are not flagged', () => {
  assert.deepEqual(ids('main.c', 'my_system(cmd);'), []);
  assert.deepEqual(ids('main.c', 'popen2(cmd, "r");'), []);
  assert.deepEqual(ids('main.cpp', 'int r = subsystem(cmd);'), []);
});

test('system/popen in JavaScript files are not flagged by this rule', () => {
  assert.ok(!ids('a.js', 'system(cmd);').includes('qnx-shell-exec'));
  assert.ok(!ids('a.js', 'popen(cmd);').includes('qnx-shell-exec'));
});

test('safe code without shell execution is not flagged', () => {
  assert.deepEqual(ids('main.c', '#include <stdio.h>\nint main() {\n  printf("hello\\n");\n  return 0;\n}'), []);
  assert.deepEqual(ids('proc.hpp', '#pragma once\nint add(int a, int b);'), []);
});

const ioIds = (path, code) => runStaticRules([src(path, code)]).filter((f) => f.ruleId === 'qnx-threadctl-io');

test('ThreadCtl(_NTO_TCTL_IO, 0) in a C file is flagged', () => {
  const findings = ioIds('driver.c', '#include <sys/neutrino.h>\nint setup() {\n  ThreadCtl(_NTO_TCTL_IO, 0);\n  return 0;\n}');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'medium');
  assert.equal(findings[0].category, 'Privilege Management');
  assert.equal(findings[0].cwe, 'CWE-250');
  assert.equal(findings[0].line, 3);
  assert.match(findings[0].description, /potential security concern/);
});

test('whitespace variations of ThreadCtl(_NTO_TCTL_IO, ...) are flagged', () => {
  assert.equal(ioIds('a.c', 'ThreadCtl( _NTO_TCTL_IO , 0 );').length, 1);
  assert.equal(ioIds('a.cpp', 'ThreadCtl (_NTO_TCTL_IO,0);').length, 1);
  assert.equal(ioIds('a.h', 'ThreadCtl(\t_NTO_TCTL_IO\t,\tNULL\t);').length, 1);
  assert.equal(ioIds('a.hpp', 'if (ThreadCtl( _NTO_TCTL_IO, 0 ) != -1) {}').length, 1);
});

test('unrelated ThreadCtl operations are not flagged', () => {
  assert.deepEqual(ioIds('a.c', 'ThreadCtl(_NTO_TCTL_RUNMASK, &mask);'), []);
  assert.deepEqual(ioIds('a.c', 'ThreadCtl(_NTO_TCTL_THREADS_HOLD, NULL);'), []);
  assert.deepEqual(ioIds('a.c', 'ThreadCtl(_NTO_TCTL_RUNMASK_GET, &mask);'), []);
});

test('commented-out and similarly named ThreadCtl calls are not flagged', () => {
  assert.deepEqual(ioIds('a.c', '// ThreadCtl(_NTO_TCTL_IO, 0);'), []);
  assert.deepEqual(ioIds('a.c', 'my_ThreadCtl(_NTO_TCTL_IO, 0);'), []);
  assert.deepEqual(ioIds('a.js', 'ThreadCtl(_NTO_TCTL_IO, 0);'), []);
});

test('name, paren and argument split across lines are flagged once', () => {
  const code = ['int setup() {', '  int rc = ThreadCtl(', '      _NTO_TCTL_IO,', '      0);', '  return rc;', '}'].join('\n');
  const findings = ioIds('driver.c', code);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 2);
  assert.equal(findings[0].cwe, 'CWE-250');
});

test('function name and parenthesis on separate lines are flagged', () => {
  const findings = ioIds('a.c', 'int rc = ThreadCtl\n    (_NTO_TCTL_IO, 0);');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 1);
});

test('comments between the split tokens do not hide the call', () => {
  assert.equal(ioIds('a.c', 'ThreadCtl( /* request I/O */\n    _NTO_TCTL_IO, 0);').length, 1);
  assert.equal(ioIds('a.c', 'ThreadCtl( // request I/O\n    _NTO_TCTL_IO, 0);').length, 1);
});

test('multiline calls with unrelated commands are not flagged', () => {
  assert.deepEqual(ioIds('a.c', 'int rc = ThreadCtl(\n    _NTO_TCTL_RUNMASK,\n    &mask);'), []);
  assert.deepEqual(ioIds('a.c', 'int rc = ThreadCtl\n    (_NTO_TCTL_RUNMASK, &mask);'), []);
});

test('ThreadCtl mentioned without a call is not flagged', () => {
  assert.deepEqual(ioIds('a.c', 'printf("ThreadCtl");\n(void)foo();'), []);
  assert.deepEqual(ioIds('a.c', 'my_ThreadCtl(\n    _NTO_TCTL_IO, 0);'), []);
  assert.deepEqual(ioIds('a.c', 'x = ThreadCtl;\ny = _NTO_TCTL_IO;'), []);
});

test('bare ThreadCtl statement followed by an unrelated _NTO_TCTL_IO use is not flagged', () => {
  assert.deepEqual(ioIds('a.c', 'ThreadCtl;\nsome_function(_NTO_TCTL_IO);'), []);
});

test('block comment spanning lines between paren and argument is flagged once', () => {
  const code = ['ThreadCtl(', '    /* temporary', '       explanation */', '    _NTO_TCTL_IO,', '    0', ');'].join('\n');
  const findings = ioIds('a.c', code);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 1);
});

test('a call hidden inside a block comment is not flagged', () => {
  assert.deepEqual(ioIds('a.c', '/* disable io:\nThreadCtl(_NTO_TCTL_IO, 0);\n*/'), []);
  assert.deepEqual(ioIds('a.c', 'x = 1; /* ThreadCtl(_NTO_TCTL_IO, 0); */'), []);
});

test('ThreadCtl-shaped text inside a string is not flagged', () => {
  assert.deepEqual(ioIds('a.c', 'char *s = "ThreadCtl(_NTO_TCTL_IO, 0);";'), []);
});

test('comment markers inside strings do not hide a real call', () => {
  assert.equal(ioIds('a.c', 'char *u = "http://x";\nThreadCtl(_NTO_TCTL_IO, 0);').length, 1);
  assert.equal(ioIds('a.c', 'char *s = "/*";\nThreadCtl(_NTO_TCTL_IO, 0);').length, 1);
});

test('two ThreadCtl calls flag only the I/O one', () => {
  const findings = ioIds('a.c', 'ThreadCtl(_NTO_TCTL_IO, 0);\nThreadCtl(_NTO_TCTL_RUNMASK, 0);');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 1);
});

test('punctuation inside a string cannot satisfy the call pattern', () => {
  assert.deepEqual(ioIds('a.c', 'const char *message = ThreadCtl "(_NTO_TCTL_IO";'), []);
  assert.deepEqual(ioIds('a.c', 'log("ThreadCtl (_NTO_TCTL_IO");'), []);
});

const abIds = (path, code) => runStaticRules([src(path, code)]).filter((f) => f.ruleId === 'qnx-ability-priv-grant');

test('separate ALLOW and ABLE_PRIV arguments are not combined', () => {
  // One ability is a single identifier-operation-domain argument ORed
  // together (QNX 8.0 docs); an op in one argument and an ability in
  // another is not an explicit grant.
  assert.deepEqual(abIds('a.c', 'procmgr_ability(0, PROCMGR_AOP_ALLOW, PROCMGR_AID_ABLE_PRIV, NULL);'), []);
  assert.deepEqual(abIds('a.c', 'procmgr_ability(0, PROCMGR_AID_ABLE_PRIV, PROCMGR_AOP_ALLOW, NULL);'), []);
});

test('flag order within one specification does not matter', () => {
  assert.equal(abIds('a.c', 'procmgr_ability(0, PROCMGR_AID_ABLE_PRIV | PROCMGR_AOP_ALLOW, NULL);').length, 1);
  assert.equal(abIds('a.c', 'procmgr_ability(0, PROCMGR_AOP_ALLOW | PROCMGR_AOP_SUBRANGE | PROCMGR_AID_ABLE_PRIV, PROCMGR_AID_EOL);').length, 1);
});

test('multiline ability grants are flagged once at the call line', () => {
  const code = ['int setup() {', '  procmgr_ability(0,', '      PROCMGR_AOP_ALLOW | PROCMGR_AID_ABLE_PRIV,', '      PROCMGR_AID_EOL,', '      NULL);', '  return 0;', '}'].join('\n');
  const findings = abIds('driver.c', code);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 2);
  assert.equal(findings[0].severity, 'medium');
  assert.equal(findings[0].category, 'Privilege Management');
  assert.equal(findings[0].cwe, 'CWE-269');
});

test('ALLOW for one ability plus a bare ABLE_PRIV argument is not a grant', () => {
  assert.deepEqual(abIds('a.c', 'procmgr_ability(0, PROCMGR_AOP_ALLOW | PROCMGR_AID_IO, PROCMGR_AID_ABLE_PRIV, NULL);'), []);
});

test('compact ABLE_PRIV without ALLOW is not flagged', () => {
  assert.deepEqual(abIds('a.c', 'procmgr_ability(0, PROCMGR_AID_ABLE_PRIV, PROCMGR_AID_EOL);'), []);
});

test('DENY instead of ALLOW is not flagged', () => {
  assert.deepEqual(abIds('a.c', 'procmgr_ability(0, PROCMGR_AOP_DENY, PROCMGR_AID_ABLE_PRIV, NULL);'), []);
});

test('ALLOW of other abilities is not flagged', () => {
  assert.deepEqual(abIds('a.c', 'procmgr_ability(0, PROCMGR_AOP_ALLOW, PROCMGR_AID_IO, NULL);'), []);
  assert.deepEqual(abIds('a.c', 'procmgr_ability(0, PROCMGR_AOP_ALLOW, PROCMGR_AID_EOL, NULL);'), []);
});

test('ability flags in unrelated statements are not flagged', () => {
  assert.deepEqual(abIds('a.c', 'x = procmgr_ability;\na = PROCMGR_AOP_ALLOW;\nb = PROCMGR_AID_ABLE_PRIV;'), []);
  assert.deepEqual(abIds('a.c', 'procmgr_ability(0, PROCMGR_AOP_DENY, PROCMGR_AID_EOL, NULL);\na = PROCMGR_AOP_ALLOW;\nb = PROCMGR_AID_ABLE_PRIV;'), []);
});

test('ALLOW and ABLE_PRIV in separate ability specifications are not flagged', () => {
  const code = ['procmgr_ability(', '    0,', '    PROCMGR_AOP_ALLOW | PROCMGR_AID_IO,', '    PROCMGR_AOP_DENY | PROCMGR_AID_ABLE_PRIV,', '    PROCMGR_AID_EOL', ');'].join('\n');
  assert.deepEqual(abIds('a.c', code), []);
});

test('B: ALLOW grant alongside an unrelated DENY is flagged once', () => {
  const findings = abIds('a.c', 'procmgr_ability(0, PROCMGR_AOP_ALLOW | PROCMGR_AID_ABLE_PRIV, PROCMGR_AOP_DENY | PROCMGR_AID_IO, NULL);');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 1);
});

test('C: DENY of ABLE_PRIV alone is not flagged', () => {
  assert.deepEqual(abIds('a.c', 'procmgr_ability(0, PROCMGR_AOP_DENY | PROCMGR_AID_ABLE_PRIV, NULL);'), []);
});

test('D: ALLOW of ABLE_PRIV in one specification is flagged', () => {
  const findings = abIds('a.c', 'procmgr_ability(0, PROCMGR_AOP_ALLOW | PROCMGR_AID_ABLE_PRIV, NULL);');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 1);
});

test('E: nested parentheses do not confuse argument separation', () => {
  const findings = abIds('a.c', 'procmgr_ability(my_getpid(0, 1), PROCMGR_AOP_ALLOW | PROCMGR_AID_ABLE_PRIV, NULL);');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 1);
});

test('ability identifier without an explicit ALLOW operation is not flagged', () => {
  const code = ['procmgr_ability(', '    0,', '    PROCMGR_AID_ABLE_PRIV,', '    PROCMGR_AID_EOL', ');'].join('\n');
  assert.deepEqual(abIds('a.c', code), []);
});

test('ability calls in comments, strings, or other languages are not flagged', () => {
  assert.deepEqual(abIds('a.c', '// procmgr_ability(0, PROCMGR_AOP_ALLOW, PROCMGR_AID_ABLE_PRIV, NULL);'), []);
  assert.deepEqual(abIds('a.c', 'my_procmgr_ability(0, PROCMGR_AOP_ALLOW, PROCMGR_AID_ABLE_PRIV, NULL);'), []);
  assert.deepEqual(abIds('a.c', 'log("procmgr_ability(PROCMGR_AOP_ALLOW, PROCMGR_AID_ABLE_PRIV)");'), []);
  assert.deepEqual(abIds('a.js', 'procmgr_ability(0, PROCMGR_AOP_ALLOW, PROCMGR_AID_ABLE_PRIV, NULL);'), []);
});

test('demo fixture guardian-ability.c triggers exactly one ability finding', async () => {
  const { readFile } = await import('node:fs/promises');
  const code = await readFile(new URL('../../action/guardian-ability.c', import.meta.url), 'utf8');
  const findings = abIds('guardian-ability.c', code);
  assert.equal(findings.length, 1);
});

test('demo fixture guardian-ability-fixed.c triggers no ability finding', async () => {
  const { readFile } = await import('node:fs/promises');
  const code = await readFile(new URL('../../action/guardian-ability-fixed.c', import.meta.url), 'utf8');
  assert.deepEqual(abIds('guardian-ability-fixed.c', code), []);
});

const privIds = (path, code) => runStaticRules([src(path, code)]).map((f) => f.ruleId);
const ioPriv = (path, code) => runStaticRules([src(path, code)]).filter((f) => f.ruleId === 'qnx-threadctl-io-priv');
const irqIds = (path, code) => runStaticRules([src(path, code)]).filter((f) => f.ruleId === 'qnx-interrupt-attach');

test('ThreadCtl(_NTO_TCTL_IO_PRIV) is flagged by its own rule', () => {
  const findings = ioPriv('drv.c', '#include <sys/neutrino.h>\nint init() {\n  ThreadCtl(_NTO_TCTL_IO_PRIV, 0);\n  return 0;\n}');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 3);
  assert.equal(findings[0].cwe, 'CWE-250');
});

test('multiline IO_PRIV calls are flagged once at the call line', () => {
  const code = ['int init() {', '  ThreadCtl(', '      _NTO_TCTL_IO_PRIV, 0);', '  return 0;', '}'].join('\n');
  const findings = ioPriv('drv.c', code);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 2);
});

test('level-1 and level-0 I/O privilege never double-report', () => {
  assert.deepEqual(privIds('a.c', 'ThreadCtl(_NTO_TCTL_IO_PRIV, 0);').filter((id) => id === 'qnx-threadctl-io'), []);
  assert.deepEqual(ioPriv('a.c', 'ThreadCtl(_NTO_TCTL_IO, 0);'), []);
});

test('IO_PRIV in comments, strings, or other languages is not flagged', () => {
  assert.deepEqual(ioPriv('a.c', '// ThreadCtl(_NTO_TCTL_IO_PRIV, 0);'), []);
  assert.deepEqual(ioPriv('a.c', 'log("ThreadCtl(_NTO_TCTL_IO_PRIV, 0)");'), []);
  assert.deepEqual(ioPriv('a.js', 'ThreadCtl(_NTO_TCTL_IO_PRIV, 0);'), []);
});

test('InterruptAttach, InterruptAttachEvent and InterruptAttachThread are flagged', () => {
  assert.equal(irqIds('drv.c', 'IntrAttachHandler(0);').length, 0);
  assert.equal(irqIds('drv.c', '#include <sys/neutrino.h>\nint init() {\n  id = InterruptAttach(0, handler, 0, 0, 0);\n  return id;\n}').length, 1);
  assert.equal(irqIds('drv.c', 'InterruptAttachEvent(0, &event, 0);').length, 1);
  assert.equal(irqIds('drv.c', 'id = InterruptAttachThread(0, 0);').length, 1);
});

test('InterruptAttach in comments, strings, or other languages is not flagged', () => {
  assert.deepEqual(irqIds('a.c', '// InterruptAttach(0, h, 0, 0, 0);'), []);
  assert.deepEqual(irqIds('a.c', 'log("InterruptAttach(0, h, 0, 0, 0)");'), []);
  assert.deepEqual(irqIds('a.c', 'my_InterruptAttach(0, h, 0, 0, 0);'), []);
  assert.deepEqual(irqIds('a.js', 'InterruptAttach(0, h, 0, 0, 0);'), []);
});

test('demo fixture guardian-privilege.c triggers exactly the two new findings', async () => {
  const { readFile } = await import('node:fs/promises');
  const code = await readFile(new URL('../../action/guardian-privilege.c', import.meta.url), 'utf8');
  assert.deepEqual(privIds('guardian-privilege.c', code).sort(), ['qnx-interrupt-attach', 'qnx-threadctl-io-priv']);
});

test('demo fixture guardian-privilege-fixed.c triggers no QNX findings', async () => {
  const { readFile } = await import('node:fs/promises');
  const code = await readFile(new URL('../../action/guardian-privilege-fixed.c', import.meta.url), 'utf8');
  assert.deepEqual(privIds('guardian-privilege-fixed.c', code).filter((id) => id.startsWith('qnx-')), []);
});
