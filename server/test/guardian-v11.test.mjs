import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFile, spawn } from 'node:child_process';
import { colorsEnabled, createTerminal, terminalOptions, tone } from '../bin/guardian-terminal.mjs';
import { redactLine } from '../src/services/scanner/agent/staticRules.js';
import {
  CLI_VERSION,
  interpretNL,
  extractPaths,
  severitySummary,
  formatDuration,
  LANGUAGE_TABLE,
} from '../bin/guardian.mjs';

const serverDir = path.dirname(fileURLToPath(import.meta.url));
const bin = path.join(serverDir, '..', 'bin', 'guardian.mjs');
const samples = path.join(serverDir, '..', 'scan-samples');

const run = (args, { cwd = serverDir, env, entry = bin } = {}) =>
  new Promise((resolve) => {
    execFile(process.execPath, [entry, ...args], { cwd, encoding: 'utf8', env: env ?? process.env, timeout: 60000, maxBuffer: 16 * 1024 * 1024 }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout, stderr });
    });
  });

// Piped-stdin runs (chat mode): execFile `input` does not reliably deliver
// stdin on this platform, so write + end the pipe explicitly via spawn.
const runPiped = (args, pipedInput, { cwd = serverDir, keepOpen = false, env } = {}) =>
  new Promise((resolve) => {
    const child = spawn(process.execPath, [bin, ...args], { cwd, env, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    const timer = setTimeout(() => { child.kill(); resolve({ code: -1, stdout, stderr, timedOut: true }); }, 5000);
    child.on('close', (code) => { clearTimeout(timer); resolve({ code, stdout, stderr, timedOut: false }); });
    child.stdin.write(pipedInput);
    if (!keepOpen) child.stdin.end();
  });

test('version output is accurate', async () => {
  const r = await run(['--version']);
  assert.equal(r.code, 0);
  assert.match(r.stdout.trim(), new RegExp(`^guardian ${CLI_VERSION}$`));
  assert.equal(CLI_VERSION, '1.1.0');
});

test('help lists all commands and exits 0', async () => {
  const r = await run(['help']);
  assert.equal(r.code, 0);
  for (const word of ['scan', 'policy-check', 'verify', 'sdk', 'languages', 'chat', '--verbose', '--no-color']) {
    assert.ok(r.stdout.includes(word), `help missing: ${word}`);
  }
});

test('scan shows branding, file count, severity breakdown and duration', async () => {
  const r = await run(['scan', path.join(samples, 'js', 'vuln.js'), '--no-color']);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /DynaTech Guardian v1\.1\.0/);
  assert.match(r.stderr, /1 file\(s\) analyzed/);
  assert.match(r.stderr, /Severity: \d+ critical \| \d+ high \| \d+ medium \| \d+ low/);
  assert.match(r.stderr, /Security findings/);
  assert.match(r.stderr, /Excluded entries: 0/);
  assert.match(r.stderr, /Files skipped during analysis: 0/);
  assert.match(r.stderr, /Duration: \d+(ms|s)/);
  assert.match(r.stderr, /Scan complete/);
  assert.match(r.stderr, /\d+(ms|s)/);
  assert.match(r.stderr, /Static review flags only/);
});

test('default output is concise; --verbose adds recommendations and evidence', async () => {
  const target = path.join(samples, 'py', 'vuln.py');
  const plain = await run(['scan', target, '--no-color']);
  assert.equal(plain.code, 2);
  assert.ok(!plain.stderr.includes('Recommendation:'), 'default must stay concise');
  assert.ok(!plain.stderr.includes('Evidence (redacted):'), 'default must stay concise');
  const verbose = await run(['scan', target, '--no-color', '--verbose']);
  assert.equal(verbose.code, 2);
  assert.match(verbose.stderr, /Recommendation:/);
  assert.match(verbose.stderr, /Evidence \(redacted\):/);
});

test('NO_COLOR and --no-color strip ANSI codes', async () => {
  const target = path.join(samples, 'js', 'vuln.js');
  for (const extra of [[], ['--no-color']]) {
    const r = await run(['scan', target, ...extra], { env: { ...process.env, NO_COLOR: '1' } });
    assert.equal(r.code, 2);
    assert.ok(!r.stderr.includes('\x1b['), 'stderr must carry no ANSI codes');
  }
});

test('JSON stdout stays machine-readable with diagnostics on stderr', async () => {
  const r = await run(['scan', path.join(samples, 'js', 'vuln.js'), '--json']);
  assert.equal(r.code, 2);
  const out = JSON.parse(r.stdout);
  assert.deepEqual(out.findings.map((f) => f.ruleId).sort(), ['eval', 'secret-stripe-live']);
  assert.ok(!r.stdout.includes('\x1b['), 'stdout must carry no ANSI codes');
  assert.ok(!r.stdout.includes('DynaTech Guardian'), 'stdout must carry no branding');
  assert.match(r.stderr, /DynaTech Guardian/);
});

test('secret values are redacted in terminal and JSON output', async () => {
  const raw = 'sk_live_abcdefghijklmnop1234';
  const r = await run(['scan', path.join(samples, 'js', 'vuln.js'), '--no-color', '--verbose', '--json']);
  assert.equal(r.code, 2);
  assert.ok(!r.stderr.includes(raw), 'terminal output must not leak the secret');
  assert.ok(!r.stdout.includes(raw), 'JSON output must not leak the secret');
  assert.ok(r.stderr.includes('[REDACTED]') || r.stdout.includes('[REDACTED]'), 'redaction marker expected');
});

test('languages lists verified types and marks the rest deferred', async () => {
  const r = await run(['languages', '--no-color']);
  assert.equal(r.code, 0);
  for (const word of ['.js', '.py', '.php', '.sh', 'Dockerfile', 'Terraform', '.secpol', 'deferred']) {
    assert.ok(r.stderr.includes(word), `languages missing: ${word}`);
  }
  const j = await run(['languages', '--json']);
  assert.equal(j.code, 0);
  const out = JSON.parse(j.stdout);
  assert.ok(Array.isArray(out.languages) && out.languages.length >= 10);
});

const PAIRS = [
  ['js', 'vuln.js', 'fixed.js', ['eval', 'secret-stripe-live']],
  ['py', 'vuln.py', 'fixed.py', ['cmd-injection-py', 'pickle']],
  ['php', 'vuln.php', 'fixed.php', ['unserialize']],
  ['sh', 'vuln.sh', 'fixed.sh', ['curl-pipe-shell']],
  ['docker', 'Dockerfile.vuln', 'Dockerfile.fixed', ['curl-pipe-shell', 'docker-root-user', 'docker-unpinned-image']],
  ['tf', 'vuln.tf', 'fixed.tf', ['tf-open-ingress']],
  ['k8s', 'vuln.yaml', 'fixed.yaml', ['k8s-privileged', 'k8s-unpinned-image']],
  ['env', '.env.vuln', '.env.fixed', ['secret-stripe-live']],
];

for (const [dir, vuln, fixed, rules] of PAIRS) {
  test(`language fixture ${dir}: vuln fires, fixed is clean`, async () => {
    const bad = await run(['scan', path.join(samples, dir, vuln), '--no-color', '--json']);
    assert.equal(bad.code, 2);
    assert.deepEqual(JSON.parse(bad.stdout).findings.map((f) => f.ruleId).sort(), [...rules].sort());
    const good = await run(['scan', path.join(samples, dir, fixed), '--no-color']);
    assert.equal(good.code, 0);
    assert.match(good.stderr, /No findings/);
  });
}

test('workflow fixture: vuln fires, fixed is clean', async () => {
  const bad = await run(['scan', path.join(samples, 'workflow'), '--no-color', '--json']);
  assert.equal(bad.code, 2);
  const ids = JSON.parse(bad.stdout).findings.map((f) => f.ruleId).sort();
  assert.deepEqual(ids, ['gha-pwn-request', 'gha-script-injection', 'gha-unpinned-action']);
  const workflow = path.join(samples, 'workflow', '.github', 'workflows');
  for (const input of [workflow, path.join(workflow, 'vuln.yml')]) {
    const direct = await run(['scan', input, '--json']);
    assert.equal(direct.code, 2, direct.stderr);
    assert.deepEqual(JSON.parse(direct.stdout).findings, JSON.parse(bad.stdout).findings);
  }
  assert.equal((await run(['scan', path.join(workflow, 'fixed.yml')])).code, 0);
});

test('verify display shows totals and the coverage rule', async (t) => {
  const dir = path.join(serverDir, '.tmp-guardian-v11');
  fs.mkdirSync(dir, { recursive: true });
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const baseline = path.join(dir, 'base.json');
  await run(['scan', path.join(samples, 'js', 'vuln.js'), '--save-baseline', baseline]);
  const fixed = path.join(dir, 'vuln.js');
  fs.copyFileSync(path.join(samples, 'js', 'fixed.js'), fixed);
  const v = await run(['verify', fixed, '--baseline', baseline, '--no-color']);
  assert.equal(v.code, 0);
  assert.match(v.stderr, /Fixed +2/);
  assert.match(v.stderr, /Remaining +0/);
  assert.match(v.stderr, /New +0/);
  assert.match(v.stderr, /Compared 2 baseline finding\(s\) with 0 current finding\(s\)/);
  assert.match(v.stderr, /never as fixed/);
});

test('bare guardian without a terminal refuses instead of hanging', async () => {
  const r = await run([]);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /needs a terminal/);
});

test('chat answers offline over piped input with session memory', async () => {
  const target = path.join(samples, 'py', 'vuln.py');
  const r = await runPiped(['chat', '--no-color'], `scan ${target}\nexplain finding 1\nshow high severity findings\nexit\n`);
  assert.equal(r.code, 0);
  assert.match(r.stdout, /offline command interpretation, not AI/);
  assert.match(r.stdout, /cmd-injection-py|pickle/);
  assert.match(r.stdout, /Finding 1:/);
  assert.match(r.stdout, /Goodbye/);
});

test('chat handles help, sdk, languages, clear and unknown input', async () => {
  const r = await runPiped(['chat', '--no-color'], 'help\ncheck my QNX SDK\nshow supported languages\nclear results\nfrobnicate the moon\nexit\n');
  assert.equal(r.code, 0);
  assert.match(r.stdout, /scan this project/);
  assert.match(r.stdout, /qcc:/);
  assert.match(r.stdout, /Terraform/);
  assert.match(r.stdout, /not AI/);
});

test('NL parser: scan intents, paths and policy detection', () => {
  assert.deepEqual(interpretNL('scan this project'), { type: 'scan', policy: false, paths: ['.'] });
  assert.deepEqual(interpretNL('scan my current folder'), { type: 'scan', policy: false, paths: ['.'] });
  assert.deepEqual(interpretNL('scan "C:\\Projects\\my-app"'), { type: 'scan', policy: false, paths: ['C:\\Projects\\my-app'] });
  assert.deepEqual(interpretNL('scan C:\\Projects\\my-app'), { type: 'scan', policy: false, paths: ['C:\\Projects\\my-app'] });
  assert.deepEqual(interpretNL('scan ./src/driver.c'), { type: 'scan', policy: false, paths: ['./src/driver.c'] });
  assert.deepEqual(interpretNL('check this security policy'), { type: 'scan', policy: true, paths: [] });
  assert.deepEqual(interpretNL('audit policy/driver.secpol'), { type: 'scan', policy: true, paths: ['policy/driver.secpol'] });
});

test('NL parser: findings, explain, fix, export, sdk, session, exit', () => {
  assert.deepEqual(interpretNL('show my findings'), { type: 'show', severity: null });
  assert.deepEqual(interpretNL('show high severity findings'), { type: 'show', severity: 'high' });
  assert.deepEqual(interpretNL('explain finding 2'), { type: 'explain', n: 2 });
  assert.deepEqual(interpretNL('how do I fix finding 2'), { type: 'fix', n: 2 });
  assert.deepEqual(interpretNL('export my report'), { type: 'export', file: null });
  assert.deepEqual(interpretNL('check my QNX SDK'), { type: 'sdk' });
  assert.deepEqual(interpretNL('show supported languages'), { type: 'languages' });
  assert.deepEqual(interpretNL('clear results'), { type: 'clear' });
  assert.deepEqual(interpretNL('help'), { type: 'help' });
  assert.deepEqual(interpretNL('exit'), { type: 'exit' });
  const unknown = interpretNL('reboot the server');
  assert.equal(unknown.type, 'unknown');
});

test('NL parser: quoted and Windows paths', () => {
  assert.deepEqual(extractPaths('scan "my app/driver test.c"'), ['my app/driver test.c']);
  assert.deepEqual(extractPaths('scan C:\\Projects\\my-app'), ['C:\\Projects\\my-app']);
  assert.deepEqual(extractPaths("check 'policy/driver.secpol'"), ['policy/driver.secpol']);
});

test('summary helpers count severities and format durations', () => {
  assert.deepEqual(severitySummary([{ severity: 'critical' }, { severity: 'high' }, { severity: 'weird' }]), { critical: 1, high: 1, medium: 1, low: 0 });
  assert.equal(formatDuration(89), '89ms');
  assert.equal(formatDuration(1500), '1.5s');
  assert.ok(LANGUAGE_TABLE.length >= 10);
});

test('existing exit codes are preserved', async () => {
  const clean = await run(['scan', path.join(samples, 'js', 'fixed.js')]);
  assert.equal(clean.code, 0);
  const dirty = await run(['scan', path.join(samples, 'js', 'vuln.js')]);
  assert.equal(dirty.code, 2);
  const bogus = await run(['frobnicate']);
  assert.equal(bogus.code, 1);
});

function scratch(t) {
  const dir = fs.mkdtempSync(path.join(serverDir, '.guardian-regression-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('a linked CLI entry still invokes main', async (t) => {
  const dir = scratch(t);
  const alias = path.join(dir, 'guardian.mjs');
  let entry = alias;
  if (process.platform === 'win32') {
    fs.symlinkSync(path.dirname(bin), alias, 'junction');
    entry = path.join(alias, 'guardian.mjs');
  } else {
    fs.symlinkSync(bin, alias);
  }
  const result = await run(['--version'], { entry });
  assert.equal(result.code, 0, result.stderr);
  assert.equal(result.stdout.trim(), 'guardian 1.1.0');
});

test('standalone staging uses separate version metadata without backend dependencies', async (t) => {
  const dir = scratch(t);
  const stage = path.join(dir, 'package');
  const result = await run([stage], { entry: path.join(path.dirname(bin), 'stage-guardian-package.mjs') });
  assert.equal(result.code, 0, result.stderr);
  const metadata = JSON.parse(fs.readFileSync(path.join(stage, 'package.json'), 'utf8'));
  const backend = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  const lock = JSON.parse(fs.readFileSync(new URL('../package-lock.json', import.meta.url), 'utf8'));
  assert.equal(backend.version, lock.version);
  assert.equal(metadata.version, CLI_VERSION);
  assert.equal(metadata.name, 'dynatech-guardian-cli');
  assert.deepEqual(Object.keys(metadata.dependencies || {}), []);
  assert.equal(fs.existsSync(path.join(stage, 'src', 'server.js')), false);
  assert.equal(fs.existsSync(path.join(stage, 'bin', 'guardian.cmd')), true);
  if (process.platform !== 'win32') assert.ok(fs.statSync(path.join(stage, metadata.bin.guardian)).mode & 0o111);
  const scan = await run(['scan', path.join(samples, 'js', 'vuln.js'), '--json'], { entry: path.join(stage, metadata.bin.guardian) });
  assert.equal(scan.code, 2, scan.stderr);
  assert.equal(JSON.parse(scan.stdout).findings.length, 2);
});

test('chat keeps command verbs separate from relative path operands', async (t) => {
  const dir = scratch(t);
  fs.mkdirSync(path.join(dir, 'sdk'));
  fs.writeFileSync(path.join(dir, 'sdk', 'export.js'), 'eval(input);\n// export source-command.json\n');
  assert.deepEqual(interpretNL('scan ./sdk'), { type: 'scan', policy: false, paths: ['./sdk'] });
  assert.deepEqual(interpretNL('scan ..\\sdk'), { type: 'scan', policy: false, paths: ['..\\sdk'] });
  assert.deepEqual(interpretNL('scan "./my project" ./dir.'), { type: 'scan', policy: false, paths: ['./my project', './dir.'] });
  assert.equal(interpretNL('please do not export report.json').type, 'unknown');
  assert.equal(interpretNL('sdk --compile source.c').type, 'unknown');
  const result = await runPiped(['chat'], 'scan ./sdk\nexplain finding 1\nplease do not export accidental.json\nexit\n', { cwd: dir });
  assert.equal(result.code, 0, result.stderr);
  assert.match(result.stdout, /Finding 1:/);
  assert.match(result.stdout, /source-command\.json/);
  assert.equal(fs.existsSync(path.join(dir, 'source-command.json')), false);
  assert.equal(fs.existsSync(path.join(dir, 'accidental.json')), false);
});

test('SDK detection only checks for configured files', async (t) => {
  const dir = scratch(t);
  const suffix = process.platform === 'win32' ? '.exe' : '';
  for (const name of ['qcc', 'secpolcompile']) {
    fs.writeFileSync(path.join(dir, name + suffix), 'This fixture is only a file.', { mode: 0o755 });
  }
  const env = { ...process.env, PATH: dir, QNX_HOST: '' };
  assert.equal((await run(['sdk'], { env })).code, 0);
  const chat = await runPiped(['chat'], 'sdk\nexit\n', { env });
  assert.match(chat.stdout, /qcc: found\. secpolcompile: found/);
});

test('scan reports, baselines and explicit chat exports never overwrite files', async (t) => {
  const dir = scratch(t);
  const target = path.join(samples, 'js', 'vuln.js');
  const existing = path.join(dir, 'existing.json');
  fs.writeFileSync(existing, 'preserve this');
  for (const flag of ['--out', '--save-baseline']) {
    const result = await run(['scan', target, '--json', flag, existing]);
    assert.equal(result.code, 1);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, /Report already exists/);
  }
  const chat = await runPiped(['chat'], 'scan "' + target + '"\nexport existing.json\nexport new.json\nexit\n', { cwd: dir });
  assert.match(chat.stdout, /Report already exists/);
  assert.equal(fs.readFileSync(existing, 'utf8'), 'preserve this');
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'new.json'), 'utf8')).findings.length, 2);
});

test('piped chat exits with its writer still open and bounds command lines', async () => {
  const input = 'x'.repeat(5000) + '\r\nhelp\r\nexit\r\nshow my findings\r\n';
  const chat = await runPiped(['chat'], input, { keepOpen: true });
  assert.equal(chat.timedOut, false);
  assert.equal(chat.code, 0);
  assert.match(chat.stdout, /4096-character limit/);
  assert.match(chat.stdout, /Goodbye/);
  assert.doesNotMatch(chat.stdout, /No scan yet/);
});

test('control characters in findings and chat input are printed as escaped text', async (t) => {
  const dir = scratch(t);
  fs.writeFileSync(path.join(dir, 'source.js'), 'eval(input);\n// marker \x1b \x9b \u202e end\n');
  const result = await run(['scan', './source.js', '--verbose'], { cwd: dir });
  assert.equal(result.code, 2);
  assert.match(result.stderr, /marker \\u001b \\u009b \\u202e end/);
  const json = await run(['scan', './source.js', '--json'], { cwd: dir });
  assert.doesNotMatch(json.stdout, /[\x1b\x9b\u202e]/);
  assert.match(JSON.parse(json.stdout).findings[0].snippet, /\x1b \x9b \u202e/);
  const chat = await runPiped(['chat'], 'scan ./source.js\nexplain finding 1\nunknown \x1b\nexit\n', { cwd: dir });
  assert.match(chat.stdout, /marker \\u001b \\u009b \\u202e end/);
  assert.doesNotMatch(chat.stdout, /[\x1b\x9b\u202e]/);
});

test('large scan and verify JSON documents reach stdout in full', async (t) => {
  const dir = scratch(t);
  const src = path.join(dir, 'source');
  fs.mkdirSync(src);
  for (let index = 0; index < 160; index++) {
    fs.writeFileSync(path.join(src, 'script-' + index + '.js'), ('eval(input); // ' + 'a'.repeat(120) + '\n').repeat(5));
  }
  const baseline = path.join(dir, 'baseline.json');
  const scan = await run(['scan', src, '--json', '--save-baseline', baseline]);
  assert.equal(scan.code, 2);
  assert.ok(scan.stdout.length > 256 * 1024);
  assert.equal(JSON.parse(scan.stdout).findings.length, 800);
  const verify = await run(['verify', src, '--baseline', baseline, '--json']);
  assert.equal(verify.code, 2);
  assert.equal(JSON.parse(verify.stdout).remainingFindings.length, 800);
});

test('traversal skips linked and excluded trees but counts unsupported directory entries', async (t) => {
  const dir = scratch(t);
  const scanDir = path.join(dir, 'scan');
  fs.mkdirSync(scanDir);
  fs.writeFileSync(path.join(scanDir, 'clean.js'), 'const number = 1;\n');
  fs.mkdirSync(path.join(dir, 'external'));
  fs.writeFileSync(path.join(dir, 'external', 'outside.js'), 'eval(input);\n');
  fs.symlinkSync(path.join(dir, 'external'), path.join(scanDir, 'link'), process.platform === 'win32' ? 'junction' : 'dir');
  for (const subdir of ['node_modules', '.github/other']) {
    const excluded = path.join(scanDir, subdir);
    fs.mkdirSync(excluded, { recursive: true });
    fs.writeFileSync(path.join(excluded, 'ignored.js'), 'eval(input);\n');
  }
  assert.equal((await run(['scan', scanDir])).code, 0);
  assert.equal((await run(['scan', path.join(scanDir, 'link', 'outside.js')])).code, 1);
  assert.equal((await run(['scan', path.join(scanDir, 'node_modules', 'ignored.js')])).code, 1);
  for (let index = 0; index < 5000; index++) fs.writeFileSync(path.join(scanDir, index + '.txt'), '');
  const capped = await run(['scan', scanDir, '--json']);
  assert.equal(capped.code, 1);
  assert.equal(capped.stdout, '');
  assert.match(capped.stderr, /filesystem entries/);
});

test('CLI bounds reads and aggregate candidate memory before analysis', async (t) => {
  const dir = scratch(t);
  const huge = path.join(dir, 'huge.js');
  fs.closeSync(fs.openSync(huge, 'w'));
  fs.truncateSync(huge, 10 * 1024 * 1024);
  const one = await run(['scan', huge, '--json']);
  assert.equal(one.code, 1);
  assert.match(one.stderr, /byte read limit/);
  const archive = path.join(dir, 'huge.zip');
  fs.closeSync(fs.openSync(archive, 'w'));
  fs.truncateSync(archive, 51 * 1024 * 1024);
  const zip = await run(['scan', archive, '--json']);
  assert.equal(zip.code, 1);
  assert.match(zip.stderr, /byte read limit/);
  const text = 'const x = 1;\n'.repeat(22500);
  for (let index = 0; index < 74; index++) fs.writeFileSync(path.join(dir, index + '.js'), text);
  const many = await run(['scan', dir, '--json']);
  assert.equal(many.code, 1);
  assert.match(many.stderr, /candidate memory limit/);
  assert.equal(many.stdout, '');
});

test('runtime-generated key labels are clean and literal credentials stay redacted', async (t) => {
  const dir = scratch(t);
  const source = path.join(dir, 'generate.js');
  const dynamic = "console.log('SIGNING_PRIVATE_KEY_BASE64=' + Buffer.from(key).toString('base64'));";
  fs.writeFileSync(source, dynamic + '\n' + dynamic.replaceAll(' + ', '+'));
  const clean = await run(['scan', source, '--json']);
  assert.equal(clean.code, 0, clean.stderr);
  assert.deepEqual(JSON.parse(clean.stdout).findings, []);

  const literals = ['LOCALFixture77+ABCD=', 'LOCALFixture88+ABCD=', 'LOCALFixture99+ABCD=', 'LOCALFixtureOO+ABCD='];
  fs.writeFileSync(source, [
    "console.log('SIGNING_PRIVATE_KEY_BASE64=" + literals[0] + "');",
    "const SIGNING_PRIVATE_KEY_BASE64 = '" + literals[1] + "';",
    'const settings = { "private_key": "' + literals[2] + '" };',
    'settings["signing_key"] = "' + literals[3] + '";',
  ].join('\n'));
  const result = await run(['scan', source, '--json']);
  const terminal = await run(['scan', source, '--verbose']);
  assert.equal(result.code, 2);
  assert.deepEqual(JSON.parse(result.stdout).findings.map((finding) => finding.ruleId), ['secret-assign', 'generic-secret', 'generic-secret', 'secret-assign']);
  for (const value of literals) {
    assert.ok(!result.stdout.includes(value));
    assert.ok(!terminal.stderr.includes(value));
  }
  assert.match(result.stdout, /\[REDACTED\]/);
  const chat = await runPiped(['chat'], 'scan ./generate.js\nfix finding 1\nexplain finding 1\nexit\n', { cwd: dir });
  assert.match(chat.stdout, /guardian scan \.\/before --save-baseline baseline\.json/);
  assert.match(chat.stdout, /guardian verify \.\/after --baseline baseline\.json/);
  assert.match(chat.stdout, /application key-rotation procedure/);
  assert.ok(literals.every((value) => !chat.stdout.includes(value)));
  const php = path.join(dir, 'check.php');
  fs.writeFileSync(php, "<?php $apiKey = '" + literals[0] + "';\n");
  const phpScan = await run(['scan', php, '--json']);
  assert.equal(phpScan.code, 2);
  assert.ok(!phpScan.stdout.includes(literals[0]));
});

test('known fallback values, crypto keys and private key bodies stay out of scan evidence', async (t) => {
  const dir = scratch(t);
  const values = ['LOCALFallback77', 'LOCALFallback88', 'LOCALHmacKey99', 'LOCALPemPayload11', 'LOCALvalue Env Value 55'];
  fs.writeFileSync(path.join(dir, 'secrets.js'), [
    "const value = process.env.SIGNING_SECRET || '" + values[0] + "';",
    "createHmac('sha256', '" + values[2] + "');",
    'const privateKey = ' + String.fromCharCode(96) + '-----BEGIN PRIVATE KEY-----',
    values[3],
    '-----END PRIVATE KEY-----' + String.fromCharCode(96) + ';',
  ].join('\n'));
  fs.writeFileSync(path.join(dir, 'secrets.py'), 'value = os.getenv("SESSION_TOKEN", "' + values[1] + '")\n');
  fs.writeFileSync(path.join(dir, '.env'), 'SESSION_SECRET="' + values[4] + '"\n');
  const result = await run(['scan', dir, '--json']);
  assert.equal(result.code, 2);
  const findings = JSON.parse(result.stdout).findings;
  for (const id of ['secret-fallback', 'secret-fallback-py', 'hardcoded-crypto-key', 'secret-private-key', 'env-secret']) {
    assert.ok(findings.some((finding) => finding.ruleId === id), id);
  }
  assert.ok(values.every((value) => !result.stdout.includes(value)));
});

test('JSX password inputs and conditional display attributes are not credentials', async (t) => {
  const dir = scratch(t);
  const page = path.join(dir, 'workspace.tsx');
  const inputs = [
    '<input type="password" name="password" autoComplete="new-password" />',
    "<input type='password' autoComplete={'current-password'} />",
    '<input type="password" autoComplete={register ? \'new-password\' : \'current-password\'} />',
    '<input autoComplete={enabled ? register ? "off" : "new-password" : "current-password"} />',
    '<input placeholder={register ? "password" : "Existing passphrase"} title={register ? "api-token" : "Existing access token"} />',
    '<input name={register ? "password" : "existing-password"} aria-label={register ? "private-key" : "Recovery key"} />',
  ];
  fs.writeFileSync(page, 'export const Fields = <>\n' + inputs.join('\n') + '\n</>;\n');
  const scan = await run(['scan', page, '--json']);
  assert.equal(scan.code, 0, scan.stderr);
  assert.deepEqual(JSON.parse(scan.stdout).findings, []);
  for (const input of inputs) assert.equal(redactLine(input), input);
});

test('credential properties and assignments beside JSX hints remain detectable and redacted', async (t) => {
  const dir = scratch(t);
  const page = path.join(dir, 'workspace.tsx');
  const hint = "autoComplete={register ? 'new-password' : 'current-password'}";
  const literal = 'LocalFixtureValue87';
  const assigned = 'LocalFixtureValue96';
  const inputs = [
    'const Field = <input ' + hint + ' password="' + literal + '" />;',
    'const config = active ? { "password": "new-password" } : {}; ',
    'const value = register ? password = "' + assigned + '" : password;',
  ];
  fs.writeFileSync(page, inputs.join('\n'));
  const scan = await run(['scan', page, '--json']);
  assert.equal(scan.code, 2, scan.stderr);
  const output = JSON.parse(scan.stdout);
  assert.deepEqual(output.findings.map(({ ruleId, line }) => [ruleId, line]), [
    ['generic-secret', 1], ['generic-secret', 2], ['generic-secret', 3],
  ]);
  assert.match(output.findings[0].snippet, /new-password' : 'current-password'/);
  assert.match(redactLine(inputs[1]), /"password": "\[REDACTED\]"/);
  assert.doesNotMatch(scan.stdout, new RegExp(literal + '|' + assigned));
});

test('coverage separates excluded entries from skipped analysis in terminal and JSON modes', async (t) => {
  const dir = scratch(t);
  fs.writeFileSync(path.join(dir, 'clean.js'), 'const value = true;\n');
  fs.writeFileSync(path.join(dir, 'README.md'), 'Documentation\n');
  const excluded = path.join(dir, 'node_modules');
  fs.mkdirSync(excluded);
  fs.writeFileSync(path.join(excluded, 'one.js'), 'const one = 1;\n');
  fs.writeFileSync(path.join(excluded, 'two.js'), 'const two = 2;\n');
  fs.writeFileSync(path.join(dir, 'sample.test.js'), 'const sample = true;\n');
  fs.writeFileSync(path.join(dir, 'binary.js'), Buffer.alloc(16));
  const huge = path.join(dir, 'large.js');
  fs.closeSync(fs.openSync(huge, 'w'));
  fs.truncateSync(huge, 400 * 1024);
  for (const flags of [[], ['--json']]) {
    const result = await run(['scan', dir, ...flags]);
    assert.equal(result.code, 0);
    assert.match(result.stderr, /Coverage: 1 file\(s\) analyzed/);
    assert.match(result.stderr, /Excluded entries: 2/);
    assert.match(result.stderr, /Files skipped during analysis: 3/);
    if (flags.length) assert.deepEqual(JSON.parse(result.stdout), { tool: 'guardian', command: 'scan', findings: [] });
  }
});

test('terminal roles use selective severity colors and support safe prompts', () => {
  let screen = '';
  const term = createTerminal({ write: (text) => { screen += text; } }, { color: 'always', env: {} });
  for (const severity of ['critical', 'high', 'medium', 'low']) {
    term.line(tone(severity, severity.toUpperCase()), ' Finding title');
  }
  for (const [severity, color] of [['CRITICAL', '1;31'], ['HIGH', '91'], ['MEDIUM', '33'], ['LOW', '94']]) {
    assert.ok(screen.includes('\x1b[' + color + 'm' + severity + '\x1b[0m Finding title'));
  }
  assert.equal(term.prompt(tone('brand', 'guardian>'), ' '), '\x1b[36mguardian>\x1b[0m ');
  assert.match(term.prompt(tone('path', 'repo\x1b[2J\u202e.c')), /repo\\u001b\[2J\\u202e\.c/);
  assert.doesNotMatch(screen, /\x1b\[(?:4[0-9]|10[0-7])m/);
});

test('automatic colors use the output stream and honor terminal capabilities and NO_COLOR', () => {
  const tty = { isTTY: true, hasColors: (count) => count <= 16 };
  assert.equal(colorsEnabled(tty, {}), true);
  assert.equal(colorsEnabled({ ...tty, hasColors: () => false }, {}), false);
  assert.equal(colorsEnabled({}, {}), false);
  assert.equal(colorsEnabled(tty, { NO_COLOR: '1' }), false);
  assert.equal(colorsEnabled(tty, { TERM: 'dumb' }), false);
  assert.equal(colorsEnabled({}, { NO_COLOR: '1' }, 'always'), true);
  assert.equal(colorsEnabled(tty, {}, 'never'), false);
  assert.deepEqual(terminalOptions(['--no-color', 'help', '--color=always']), {
    args: ['help'], options: { color: 'never', ascii: false },
  });
});

test('CLI forced color styles diagnostics without modifying JSON stdout', async () => {
  const file = path.join(samples, 'js', 'vuln.js');
  const env = { ...process.env, COLUMNS: '', NO_COLOR: '' };
  const auto = await run(['scan', file, '--json', '--color=auto'], { env });
  const forced = await run(['--color=always', 'scan', file, '--json'], { env });
  const plain = await run(['scan', file, '--json', '--color=never'], { env });
  assert.equal(forced.code, 2);
  assert.match(forced.stderr, /\x1b\[36mDynaTech Guardian v1\.1\.0\x1b\[0m/);
  assert.doesNotMatch(auto.stderr + plain.stderr, /\x1b/);
  assert.doesNotMatch(forced.stdout, /\x1b/);
  assert.deepEqual(JSON.parse(forced.stdout), JSON.parse(auto.stdout));
  assert.deepEqual(JSON.parse(plain.stdout), JSON.parse(auto.stdout));
  const badFlag = await run(['--help', '--color=automatic'], { env });
  assert.equal(badFlag.code, 1);
  assert.match(badFlag.stderr, /--color=auto/);
  const help = await run(['--help', '--color=always'], { env });
  assert.match(help.stdout, /\x1b\[36mCommands/);
  const clean = await run(['scan', path.join(samples, 'js', 'fixed.js'), '--color=always'], { env });
  assert.match(clean.stderr, /\x1b\[32mNo findings\x1b\[0m/);
  assert.match(clean.stderr, /not proof of security/);
});

test('narrow terminals wrap styled text and offer an ASCII fallback', async () => {
  const result = await run(['scan', path.join(samples, 'js', 'vuln.js'), '--verbose', '--ascii', '--color=always'], {
    env: { ...process.env, COLUMNS: '36' },
  });
  const plain = result.stderr.replace(/\x1b\[[\d;]+m/g, '');
  assert.equal(result.code, 2);
  assert.match(plain, /Security findings/);
  assert.match(plain, /CRITICAL/);
  assert.match(plain, /1 file\(s\) analyzed/);
  assert.ok(plain.trimEnd().split(/\r?\n/).every((line) => line.length <= 36), plain);
  assert.doesNotMatch(plain, /[^\x00-\x7f]/);
  const help = await run(['--help'], { env: { ...process.env, TERM: 'dumb', COLUMNS: '' } });
  assert.doesNotMatch(help.stdout, /\x1b|[^\x00-\x7f]/);
});

test('chat groups findings and filtering preserves the original reference number', async (t) => {
  const dir = scratch(t);
  fs.copyFileSync(path.join(samples, 'js', 'vuln.js'), path.join(dir, 'vuln.js'));
  const result = await runPiped(['chat', '--color=always'], 'scan ./vuln.js\nshow high severity findings\nexplain finding 2\nunknown command\nexit\n', { cwd: dir });
  assert.equal(result.code, 0, result.stderr);
  const plain = result.stdout.replace(/\x1b\[[\d;]+m/g, '');
  assert.match(result.stdout, /\x1b\[36mCommand examples\x1b\[0m/);
  assert.match(plain, /Critical findings[\s\S]*\[1\][\s\S]*\[2\]/);
  const filtered = plain.split('Latest findings')[1].split('Finding 2:')[0];
  assert.match(filtered, /High findings[\s\S]*\[2\]/);
  assert.doesNotMatch(filtered, /\[1\]/);
  assert.match(plain, /Finding 2:/);
  assert.match(plain, /Recommendation:/);
  assert.match(plain, /Unsupported command/);
});

test('colored terminal paths escape untrusted filename controls while JSON preserves the path', async (t) => {
  const dir = scratch(t);
  const name = 'driver\u202e.js';
  fs.writeFileSync(path.join(dir, name), 'eval(input);\n');
  const args = ['scan', './' + name, '--color=always'];
  const result = await run(args, { cwd: dir });
  assert.equal(result.code, 2);
  assert.match(result.stderr, /\x1b\[94m\.\/driver\\u202e\.js\x1b\[0m/);
  assert.doesNotMatch(result.stderr, /\u202e/);
  const json = await run([...args, '--json'], { cwd: dir });
  assert.doesNotMatch(json.stdout, /[\x1b\u202e]/);
  assert.equal(JSON.parse(json.stdout).findings[0].file, name);
});

test('verification independently styles all four outcomes and preserves machine totals', async (t) => {
  const dir = scratch(t);
  const before = path.join(dir, 'before');
  const after = path.join(dir, 'after');
  fs.mkdirSync(before);
  fs.mkdirSync(after);
  for (const [root, name, code] of [
    [before, 'fixed.js', 'eval(input);'], [after, 'fixed.js', 'const clean = true;'],
    [before, 'new.js', 'const clean = true;'], [after, 'new.js', 'eval(input);'],
    [before, 'remaining.js', 'eval(input);'], [after, 'remaining.js', 'eval(input);'],
    [before, 'missing.js', 'eval(input);'],
  ]) fs.writeFileSync(path.join(root, name), code + '\n');
  const baseline = path.join(dir, 'baseline.json');
  assert.equal((await run(['scan', before, '--save-baseline', baseline])).code, 2);
  const args = ['verify', after, '--baseline', baseline, '--color=always'];
  const human = await run(args, { env: { ...process.env, COLUMNS: '' } });
  assert.equal(human.code, 2);
  for (const [label, color] of [['Fixed', '32'], ['Remaining', '33'], ['New', '31'], ['Not verifiable', '33']]) {
    assert.ok(human.stderr.includes('\x1b[' + color + 'm' + label.padEnd(15) + '\x1b[0m1'), human.stderr);
  }
  const json = await run([...args, '--json']);
  const out = JSON.parse(json.stdout);
  assert.equal(json.code, 2);
  assert.doesNotMatch(json.stdout, /\x1b/);
  assert.deepEqual([out.fixed, out.remaining, out.added, out.notVerifiable], [1, 1, 1, 1]);
});
