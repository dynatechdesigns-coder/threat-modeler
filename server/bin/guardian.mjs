#!/usr/bin/env node
// DynaTech Guardian CLI v1.1.0 — professional local-first developer security toolkit.
//
// Reuses the exact Guardian scanner engines (runStaticRules incl. QNX_RULES
// and QNX_SECPOL_RULES, fileLoader, compareVerifiedScans): no duplicate detectors.
// Default operation is entirely local: source files are read from disk,
// never uploaded, and the production API is never called. No network, no AI,
// no database, no credentials required.
//
//   guardian scan PATH [more paths...] [--json] [--out FILE] [--save-baseline FILE] [--include-tests] [--verbose] [--no-color]
//   guardian policy-check PATH [more paths...] [--json] [--out FILE] [--verbose] [--no-color]
//   guardian verify PATH [more paths...] --baseline FILE [--json] [--no-color]
//   guardian sdk [--compile PATH...] [--target TRIPLE]
//   guardian languages [--json]
//   guardian chat            (offline command interpretation; needs a terminal, or piped input)
//   guardian                 (interactive menu when run in a terminal)
//   guardian --version | guardian help
//
// Exit codes (CI-compatible): 0 = clean (scan: no findings; verify: nothing
// remaining, added, or unverified), 2 = findings remain or verification is
// incomplete, 1 = usage, I/O, or SDK error.
import fs from 'node:fs/promises';
import { constants, readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { createTerminal, terminalOptions, terminalText, tone } from './guardian-terminal.mjs';
import { LIMITS, loadSources, QNX_MAPPING_NAME } from '../src/services/scanner/agent/fileLoader.js';
import { analyzeStaticScan } from '../src/services/scanner/agent/staticScan.js';
import { compareVerifiedScans } from '../src/services/compare.js';

export const CLI_VERSION = JSON.parse(readFileSync(new URL('./guardian-package.json', import.meta.url), 'utf8')).version;
const TOOL_NAME = 'DynaTech Guardian';

// Files the CLI hands to the shared loader. Every entry here has dedicated
// scanner rules behind it (see `guardian languages`); other loader-supported
// extensions without dedicated rules (java, go, rb, ...) stay out so the CLI
// never claims coverage it cannot deliver.
const CODE_EXTS = new Set([
  'c', 'cc', 'cpp', 'cxx', 'h', 'hpp', 'secpol',
  'js', 'jsx', 'mjs', 'cjs', 'ts', 'tsx',
  'py', 'php', 'sh', 'bash', 'tf', 'yml', 'yaml',
]);
const MAX_WALK_ENTRIES = 5000;
const MAX_ARCHIVE_BYTES = 50 * 1024 * 1024;
const MAX_PENDING_BYTES = 20 * 1024 * 1024;
const MAX_BASELINE_BYTES = 32 * 1024 * 1024;
const MAX_CHAT_LINE = 4096;
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage', 'vendor', '__pycache__', '.venv', 'venv', 'target', '.idea', '.vscode', '__macosx']);

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'];
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };

// ---------------------------------------------------------------------------
// Style only terminal text. JSON serialization has no dependency on the theme.
let stderr = createTerminal(process.stderr);
let stdout = createTerminal(process.stdout);
const err = (...parts) => stderr.line(...parts);
const brand = () => `${TOOL_NAME} v${CLI_VERSION}`;
const escapeCode = (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`;
const jsonText = (value) => JSON.stringify(value, null, 2).replace(/[\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g, escapeCode);
const severityStyle = (severity) => SEVERITY_ORDER.includes(severity) ? severity : 'muted';
const location = (file, line) => tone('path', `${file}:${line}`);

export function severitySummary(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    const s = String(f.severity || 'medium').toLowerCase();
    if (s in counts) counts[s] += 1;
    else counts.medium += 1;
  }
  return counts;
}

export function formatDuration(ms) {
  if (ms < 1000) return `${Math.round(ms)}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

// ---------------------------------------------------------------------------
// Supported languages: only file types with real, tested scanner rules.
// ---------------------------------------------------------------------------
export const LANGUAGE_TABLE = [
  { label: 'C / C++', match: '.c .cc .cpp .cxx .h .hpp', analysis: 'QNX privilege & IPC rules, dangerous calls, secrets' },
  { label: 'JavaScript / TypeScript', match: '.js .jsx .mjs .cjs .ts .tsx', analysis: 'Injection, XSS, crypto, hardcoded secrets' },
  { label: 'Python', match: '.py', analysis: 'Command injection, unsafe deserialization, secrets' },
  { label: 'PHP', match: '.php', analysis: 'Injection, unsafe deserialization, secrets' },
  { label: 'Shell', match: '.sh .bash', analysis: 'Pipe-to-shell downloads, permissive chmod' },
  { label: 'Dockerfile', match: 'Dockerfile* *.dockerfile', analysis: 'Unpinned images, root user, secrets, remote ADD' },
  { label: 'GitHub Actions', match: '.github/workflows/*.yml', analysis: 'pull_request_target checkout, script injection, token scope' },
  { label: 'Terraform', match: '.tf', analysis: 'Open ingress, public storage/DB, encryption, IAM wildcards' },
  { label: 'Kubernetes manifests', match: '.yml/.yaml with apiVersion + kind', analysis: 'Privileged pods, host access, root, secrets' },
  { label: 'QNX security policy', match: '.secpol', analysis: 'Unrestricted attaches, wildcard file types, unlocked abilities' },
  { label: 'Environment files', match: '.env*', analysis: 'Credential hygiene for recognized secret patterns' },
];
export const LANGUAGE_DEFERRED = 'Broader languages (java, go, rb, cs, rs, swift, vue, ...) have no dedicated CLI rules yet — expansion beyond this list is deferred, not claimed.';

export function usage(toStdout = false) {
  const terminal = toStdout ? stdout : stderr;
  printHeader('Command reference', [], terminal);
  terminal.heading('Commands');
  for (const command of [
    'scan PATH... [--json] [--out FILE] [--save-baseline FILE] [--include-tests] [--verbose]',
    'policy-check PATH... [--json] [--out FILE] [--verbose]',
    'verify PATH... --baseline FILE [--json]',
    'sdk [--compile PATH...] [--target TRIPLE]',
    'languages [--json]',
    'chat                       Offline interpreter (terminal or pipe)',
    '                           Interactive menu (terminal only)',
    '--version | --help',
  ]) terminal.line('  ', tone('muted', 'guardian'), ` ${command}`);
  terminal.line();
  terminal.heading('Output');
  terminal.line('  --color=auto | --color=always | --color=never | --no-color | --ascii');
  terminal.line('  --json writes machine-readable results to stdout. Diagnostics go to stderr.');
  terminal.line('  --verbose includes explanations, recommendations and redacted evidence.');
  terminal.line('  Exit codes: 0 clean or successful | 2 findings or incomplete verification | 1 error.');
  terminal.line(tone('muted', 'Findings are static review flags, not confirmed vulnerabilities.'));
  return toStdout ? 0 : 1;
}

const isFlag = (a) => a.startsWith('--');
const takeValue = (args, i) => {
  const v = args[i + 1];
  if (v === undefined || isFlag(v)) {
    throw new Error(`Missing value for ${args[i]}.`);
  }
  return v;
};

function parseArgs(argv) {
  const [command, ...rest] = argv;
  const opts = { paths: [], json: false, out: null, saveBaseline: null, baseline: null, includeTests: false, verbose: false, compile: null, target: 'gcc_ntox86_64' };
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === '--json') opts.json = true;
    else if (a === '--include-tests') opts.includeTests = true;
    else if (a === '--verbose') opts.verbose = true;
    else if (a === '--out') { opts.out = takeValue(rest, i); i++; }
    else if (a === '--save-baseline') { opts.saveBaseline = takeValue(rest, i); i++; }
    else if (a === '--baseline') { opts.baseline = takeValue(rest, i); i++; }
    else if (a === '--compile') {
      opts.compile = [];
      while (i + 1 < rest.length && !isFlag(rest[i + 1])) opts.compile.push(rest[++i]);
    } else if (a === '--target') { opts.target = takeValue(rest, i); i++; }
    else if (a.startsWith('--')) { throw new Error(`Unknown option: ${a}`); }
    else opts.paths.push(a);
  }
  return { command, opts };
}

/** True for basenames the loader treats as scannable without an extension. */
function isSpecialBasename(lower) {
  return lower === QNX_MAPPING_NAME.toLowerCase()
    || lower === 'dockerfile' || lower.startsWith('dockerfile.') || lower.endsWith('.dockerfile')
    || lower === '.env' || lower.startsWith('.env.');
}

/** Collect files under PATH safely: no symlink following, skips hidden and
 *  build/dependency directories, and caps total entries. */
async function collectFiles(inputs) {
  const files = [];
  const roots = [];
  const seen = new Set();
  const addFile = (abs) => {
    const key = path.resolve(abs);
    if (seen.has(key)) return;
    seen.add(key);
    files.push({ key, path: key });
  };
  let visited = 0;
  const excluded = new Set();
  const countEntry = () => {
    if (++visited > MAX_WALK_ENTRIES) throw new Error(`Too many filesystem entries (limit ${MAX_WALK_ENTRIES}); point at a smaller directory.`);
  };
  const walk = async (abs, st, depth) => {
    if (st.isSymbolicLink()) { excluded.add(abs); return; }
    if (st.isFile()) {
      const lower = path.basename(abs).toLowerCase();
      const ext = path.extname(lower).slice(1);
      if (CODE_EXTS.has(ext) || isSpecialBasename(lower) || ext === 'zip') addFile(abs);
      else excluded.add(abs);
      return;
    }
    if (!st.isDirectory() || SKIP_DIRS.has(path.basename(abs).toLowerCase())) {
      excluded.add(abs);
      return;
    }
    if (depth > 25) throw new Error('Directory nesting exceeds the scan limit (25 levels).');
    const directory = await fs.opendir(abs);
    for await (const entry of directory) {
      countEntry();
      const child = path.join(abs, entry.name);
      const envFile = /^\.env(?:\.|$)/i.test(entry.name) && entry.isFile();
      if (entry.isSymbolicLink() ||
          (path.basename(abs) === '.github' && entry.name !== 'workflows') ||
          (entry.name.startsWith('.') && entry.name !== '.github' && !envFile)) {
        excluded.add(child);
        continue;
      }
      await walk(child, entry, depth + 1);
    }
  };
  for (const input of inputs) {
    countEntry();
    const abs = path.resolve(input);
    const stat = await fs.lstat(abs);
    if (stat.isSymbolicLink() || path.relative(abs, await fs.realpath(abs)) !== '' ||
        abs.split(path.sep).some((part) => SKIP_DIRS.has(part.toLowerCase()))) {
      excluded.add(abs);
      continue;
    }
    let root = stat.isDirectory() ? abs : path.dirname(abs);
    if (path.basename(root) === 'workflows' && path.basename(path.dirname(root)) === '.github') {
      root = path.dirname(path.dirname(root));
    } else if (path.basename(root) === '.github') {
      root = path.dirname(root);
    }
    roots.push(root);
    await walk(abs, stat, 0);
  }
  let root = roots[0];
  for (const inputRoot of roots.slice(1)) {
    while (true) {
      const relative = path.relative(root, inputRoot);
      if (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative)) break;
      const parent = path.dirname(root);
      if (parent === root) throw new Error('Use inputs on the same filesystem root to preserve relative paths.');
      root = parent;
    }
  }
  return {
    files: files.map(({ key, path: filePath }) => ({ key, originalName: path.relative(root, filePath).split(path.sep).join('/'), storage: 'local' })),
    excludedEntries: excluded.size,
  };
}

async function readLimited(file, limit) {
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) throw new Error('Not a regular file.');
    if (stat.size > limit) throw new Error(`File exceeds the ${limit}-byte read limit.`);
    const buffer = Buffer.allocUnsafe(stat.size + 1);
    let size = 0;
    while (size < buffer.length) {
      const { bytesRead } = await handle.read(buffer, size, buffer.length - size, size);
      if (!bytesRead) break;
      size += bytesRead;
    }
    if (size !== stat.size) throw new Error('File size changed while it was being read.');
    return buffer.subarray(0, size);
  } finally {
    await handle.close();
  }
}

async function loadLocalSources({ files, excludedEntries }, includeTests, write = err) {
  const loaded = await loadSources({
    files,
    readFile: (key) => readLimited(key, /\.zip$/i.test(key) ? MAX_ARCHIVE_BYTES : LIMITS.maxFileBytes),
    maxPendingBytes: MAX_PENDING_BYTES,
    maxPaths: MAX_WALK_ENTRIES,
    includeTests,
    log: (msg) => write(tone(msg.startsWith('[ERROR]') ? 'error' : msg.startsWith('[WARN]') ? 'warning' : 'muted', `[guardian] ${msg}`)),
  });
  loaded.intake.excludedEntries += excludedEntries;
  return loaded;
}

function restrictToPolicies(loaded) {
  const policies = loaded.sources.filter((source) => source.ext === 'secpol');
  loaded.intake.excludedEntries += loaded.sources.length - policies.length;
  loaded.sources = policies;
}

function toJson(findings) {
  return findings.map((f) => ({
    ruleId: f.ruleId || null, title: f.title, severity: f.severity,
    category: f.category, cwe: f.cwe || null, file: f.file, line: f.line,
    snippet: f.snippet || null, source: f.source || 'rule',
    ...(f.qnxEvidence ? { qnxEvidence: f.qnxEvidence, description: f.description, recommendation: f.recommendation } : {}),
  }));
}

async function writeOut(file, text) {
  if (!file) return;
  try {
    await fs.writeFile(file, text, { encoding: 'utf8', flag: 'wx' });
  } catch (error) {
    if (error.code === 'EEXIST') throw new Error(`Report already exists: ${file}. Choose a new output path.`);
    throw error;
  }
}

// ---------------------------------------------------------------------------
// Number findings once, before filtering, so session references stay stable.
function orderedFindings(findings) {
  return [...findings].sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) ||
    String(a.file).localeCompare(String(b.file)) || (a.line || 0) - (b.line || 0));
}

function findingDetails(write, finding) {
  if (finding.description) write('    ', finding.description);
  if (finding.recommendation) write('    ', tone('brand', 'Recommendation: '), finding.recommendation);
  if (finding.snippet) {
    write('    ', tone('muted', 'Evidence (redacted):'));
    for (const line of String(finding.snippet).split('\n').slice(0, 5)) write('      ', tone('muted', line));
  }
}

function findingRow(write, finding, number, { verbose = false } = {}) {
  const { severity, title, file, line, ruleId, cwe, qnxEvidence } = finding;
  write('  - ', tone('muted', `[${number}] `), tone(severityStyle(severity), String(severity || 'info').toUpperCase().padEnd(8)), ' ', title);
  write('    ', location(file, line), tone('muted', ` | ${ruleId || 'rule unavailable'}${cwe ? ` | ${cwe}` : ''}`));
  if (qnxEvidence) {
    const { policyFile, policyLine, mappingFile, processType } = qnxEvidence;
    write('    ', tone('muted', 'Policy '), location(policyFile, policyLine), tone('muted', ` | ${processType} | mapping `), tone('path', mappingFile));
  }
  if (verbose) findingDetails(write, finding);
}

function displayFindings(ordered, { write = err, verbose = false, limit = ordered.length, severity } = {}) {
  const visible = ordered.map((finding, index) => ({ finding, number: index + 1 }))
    .filter(({ finding }) => !severity || finding.severity === severity);
  let previous;
  for (const { finding, number } of visible.slice(0, limit)) {
    if (finding.severity !== previous) {
      write();
      const severity = finding.severity || 'info';
      write('  ', tone(severityStyle(severity), `${severity[0].toUpperCase()}${severity.slice(1)} findings`));
      previous = finding.severity;
    }
    findingRow(write, finding, number, { verbose });
  }
  if (visible.length > limit) write(tone('muted', `  ${visible.length - limit} more. Run "show my findings" to list all results.`));
}

function printCoverage({ sources, intake }, write = err) {
  write(`  Coverage: ${sources.length} file(s) analyzed`);
  write('  Excluded entries: ', tone('muted', String(intake.excludedEntries)));
  write('  Files skipped during analysis: ', tone(intake.skippedFiles ? 'warning' : 'muted', String(intake.skippedFiles)));
}

function printScanSummary({ loaded, findings, ms }, write = err) {
  const counts = severitySummary(findings);
  write();
  write(tone('brand', 'Summary'));
  write('  ', tone(findings.length ? 'warning' : 'success', findings.length ? 'Scan complete' : 'No findings'), ` | ${findings.length} finding(s)`);
  write('  Severity: ', ...SEVERITY_ORDER.flatMap((severity, i) => [
    ...(i ? [tone('muted', ' | ')] : []),
    tone(counts[severity] ? severity : 'muted', `${counts[severity]} ${severity}`),
  ]));
  printCoverage(loaded, write);
  write(`  Duration: ${formatDuration(ms)}`);
  if (findings.length) write('  Next: ', 'Review the highest-severity findings first.');
  write('  ', tone('muted', 'Static review flags only. A clean scan is not proof of security.'));
}

function printHeader(command, targets = [], terminal = stderr) {
  terminal.line(tone('brand', brand()), tone('muted', `  /  ${command}`));
  terminal.divider();
  for (const target of targets) terminal.line(tone('muted', 'Target  '), tone('path', target));
}

/** scan: static rules over code (+ policy) sources. */
async function cmdScan(opts, onlyPolicy) {
  if (!opts.paths.length) { err('scan needs at least one PATH.'); return usage(); }
  const started = Date.now();
  const command = onlyPolicy ? 'policy-check' : 'scan';
  printHeader(onlyPolicy ? 'Policy check' : 'Scan', opts.paths);
  const collected = await collectFiles(opts.paths);
  const loaded = await loadLocalSources(collected, opts.includeTests);
  if (onlyPolicy) restrictToPolicies(loaded);
  if (!loaded.sources.length) {
    if (loaded.smartError) err(`[guardian] ${loaded.smartError}`);
    err(tone('warning', onlyPolicy ? 'No .secpol policy files found under the given paths.' : 'No scannable source files found under the given paths (see `guardian languages`).'));
    printCoverage(loaded);
    return 1;
  }
  const { findings, ruleCoverage, qnxCoverage } = analyzeStaticScan(loaded);
  if (opts.out) {
    await writeOut(opts.out, jsonText({ tool: 'guardian', findings: toJson(findings) }));
    err(tone('success', 'Report saved  '), tone('path', opts.out));
  }
  if (opts.saveBaseline) {
    await writeOut(opts.saveBaseline, jsonText({ tool: 'guardian', kind: 'baseline', createdAt: new Date().toISOString(), findings: toJson(findings), ruleCoverage, qnxCoverage }));
    err(tone('success', 'Baseline saved  '), tone('path', opts.saveBaseline));
  }
  if (opts.json) {
    printCoverage(loaded);
    console.log(jsonText({ tool: 'guardian', command, findings: toJson(findings) }));
  }
  else {
    if (findings.length) {
      err();
      stderr.heading('Security findings');
      displayFindings(orderedFindings(findings), { verbose: opts.verbose });
    }
    printScanSummary({ loaded, findings, ms: Date.now() - started });
    if (findings.length && !opts.verbose) err('  ', tone('muted', 'Run with --verbose for remediation and evidence.'));
  }
  return findings.length ? 2 : 0;
}

/** verify: compare a fresh scan against a saved baseline report. */
async function cmdVerify(opts) {
  if (!opts.paths.length) { err('verify needs at least one PATH.'); return usage(); }
  if (!opts.baseline) { err('verify needs --baseline FILE (a report saved with scan --save-baseline).'); return usage(); }
  const started = Date.now();
  let baseline;
  try {
    baseline = JSON.parse((await readLimited(opts.baseline, MAX_BASELINE_BYTES)).toString('utf8'));
  } catch {
    err(tone('error', 'Cannot read baseline report: '), tone('path', opts.baseline));
    return 1;
  }
  if (!Array.isArray(baseline?.findings)) { err(tone('error', 'Baseline file is not a Guardian report (missing findings array).')); return 1; }
  const collected = await collectFiles(opts.paths);
  const loaded = await loadLocalSources(collected, opts.includeTests);
  if (!loaded.sources.length) {
    printCoverage(loaded);
    throw new Error('Cannot verify: no scannable source files were loaded. Provide readable supported source files, a project directory, or a ZIP containing supported source files.');
  }
  const { findings, ruleCoverage, qnxCoverage } = analyzeStaticScan(loaded);
  const out = compareVerifiedScans(
    { status: 'completed', findings: baseline.findings, ruleCoverage: Array.isArray(baseline.ruleCoverage) ? baseline.ruleCoverage : [] },
    { status: 'completed', findings: toJson(findings), ruleCoverage, qnxCoverage },
  );
  if (opts.json) {
    printCoverage(loaded);
    console.log(jsonText({ tool: 'guardian', command: 'verify', fixed: out.fixed.length, remaining: out.remaining.length, added: out.added.length, notVerifiable: out.notVerifiable.length, fixedFindings: out.fixed, remainingFindings: out.remaining, addedFindings: out.added, notVerifiableFindings: out.notVerifiable }));
  } else {
    printHeader('Verify', opts.paths);
    err(tone('muted', 'Baseline  '), tone('path', opts.baseline));
    err();
    stderr.heading('Comparison');
    for (const [label, style, items] of [
      ['Fixed', 'success', out.fixed], ['Remaining', 'warning', out.remaining],
      ['New', 'error', out.added], ['Not verifiable', 'warning', out.notVerifiable],
    ]) {
      err('  ', tone(style, label.padEnd(15)), String(items.length));
      for (const f of items) {
        err('    ', tone('muted', '- '), f.title);
        err('      ', location(f.file, f.line), tone('muted', f.ruleId ? ` | ${f.ruleId}` : ''));
      }
    }
    err();
    err(`  Compared ${baseline.findings.length} baseline finding(s) with ${findings.length} current finding(s).`);
    printCoverage(loaded);
    err(`  Duration: ${formatDuration(Date.now() - started)}`);
    err('  ', tone('muted', 'Missing or skipped inputs are reported as not verifiable, never as fixed.'));
  }
  return out.remaining.length || out.added.length || out.notVerifiable.length ? 2 : 0;
}

const ALLOWED_TARGETS = new Set(['gcc_ntox86_64', 'gcc_ntox86_64_cxx', 'gcc_ntox86_64_gpp', 'gcc_ntoaarch64le', 'gcc_ntoaarch64le_cxx', 'gcc_ntoaarch64le_gpp']);

async function findSdkTool(name) {
  const host = process.env.QNX_HOST;
  const search = [
    ...(host && path.isAbsolute(host) ? [path.join(host, 'usr', 'bin')] : []),
    ...(process.env.PATH || '').split(path.delimiter).filter((entry) => path.isAbsolute(entry)),
  ];
  const filename = process.platform === 'win32' ? `${name}.exe` : name;
  for (const directory of search) {
    const candidate = path.join(directory, filename);
    try {
      if (!(await fs.stat(candidate)).isFile()) continue;
      await fs.access(candidate, constants.X_OK);
      return candidate;
    } catch { /* Check the next configured directory. */ }
  }
  return null;
}

/** Locate SDK tools without launching them. Only explicit --compile starts qcc. */
async function cmdSdk(opts) {
  if (opts.compile && !opts.compile.length) throw new Error('--compile needs at least one C/C++ file.');
  if (opts.compile && !ALLOWED_TARGETS.has(opts.target)) {
    throw new Error(`Refusing unknown QNX target "${opts.target}". Allowed: ${[...ALLOWED_TARGETS].join(', ')}.`);
  }
  const files = (opts.compile || []).map((file) => path.resolve(file));
  for (const file of files) {
    if (!/\.(c|cpp|cc|cxx)$/i.test(file)) throw new Error(`Refusing non-C/C++ input: ${file}`);
  }
  const [qcc, secpolcompile] = await Promise.all([findSdkTool('qcc'), findSdkTool('secpolcompile')]);
  if (!opts.json) printHeader('QNX SDK');
  err('qcc (QNX SDP 8.0 C/C++ compiler): ', tone(qcc ? 'path' : 'warning', qcc ?? 'NOT FOUND on PATH'));
  err('secpolcompile (QNX policy compiler): ', tone(secpolcompile ? 'path' : 'warning', secpolcompile ?? 'NOT FOUND on PATH'));
  if (!opts.compile) {
    err('Detection only. Pass --compile <C files> to opt in to local compilation (binaries are built, never executed).');
    return qcc && secpolcompile ? 0 : 2;
  }
  if (!qcc) throw new Error('Refusing: qcc is not installed. Guardian never installs or redistributes the proprietary QNX SDK.');

  const scratch = await fs.mkdtemp(path.join(process.cwd(), '.guardian-qcc-'));
  const out = path.join(scratch, 'output');
  try {
    const args = ['-V', opts.target, '-o', out, ...files];
    err(`Running: qcc ${args.join(' ')} (local only; the binary is never executed)`);
    const result = spawnSync(qcc, args, { encoding: 'utf8', timeout: 120000 });
    err(`qcc exit code: ${result.status}`);
    for (const line of [result.stdout, result.stderr].filter(Boolean).flatMap((value) => value.trimEnd().split(/\r?\n/))) err(line);
    if (result.status !== 0) throw new Error('Compilation failed: this is build validation, not a security verdict.');
    err(tone('success', 'Compilation succeeded'), tone('muted', ' | Build validation only. The binary was not executed.'));
    return 0;
  } finally {
    await fs.rm(scratch, { recursive: true, force: true });
  }
}

const HERE_WORDS = /^(?:here|(?:this|current|my(?: current)?) (?:project|folder|directory|dir|repo|workspace))$/i;
const PATH_TOKEN = /"([^"]+)"|'([^']+)'|`([^`]+)`|([^\s"'`]+)/g;

/** Split paths without trimming meaningful punctuation or interpreting path names as actions. */
function parsePaths(value) {
  if (!value) return [];
  if (HERE_WORDS.test(value)) return ['.'];
  const matches = [...value.matchAll(PATH_TOKEN)];
  let offset = 0;
  for (const match of matches) {
    const gap = value.slice(offset, match.index);
    if (gap.trim() || (offset && !gap) || /[\x00-\x1f\x7f-\x9f]/.test(match[0])) return [];
    if (match[4] && /[;&|<>]/.test(match[4])) return [];
    offset = match.index + match[0].length;
  }
  if (value.slice(offset).trim()) return [];
  return [...new Set(matches.map((match) => match[1] ?? match[2] ?? match[3] ?? match[4]))];
}

export function extractPaths(text) {
  return parsePaths(String(text || '').trim().replace(/^(?:scan|check|audit|inspect|review|verify)\s+/i, ''));
}

/** Interpret one command at a time. Findings and source text never enter this parser. */
export function interpretNL(rawText) {
  const text = String(rawText || '').trim();
  const lower = text.toLowerCase();
  if (!lower) return { type: 'empty' };
  if (/^(?:exit|quit|bye|q|done|close)$/.test(lower)) return { type: 'exit' };
  if (/^(?:help|\?|what can you do|commands)$/.test(lower)) return { type: 'help' };
  if (/^(?:clear|reset|forget) (?:results|findings|report|session|scan)$/.test(lower)) return { type: 'clear' };
  if (/^(?:sdk|check (?:my |the )?(?:qnx )?(?:sdk|toolchain))$/.test(lower)) return { type: 'sdk' };
  if (/^(?:languages|(?:show |list )?supported (?:languages|file types))$/.test(lower)) return { type: 'languages' };

  const exportMatch = text.match(/^export(?:\s+(?:my report(?:\s+to)?|report(?:\s+to)?))?(?:\s+(.+))?$/i);
  if (exportMatch) {
    const files = parsePaths(exportMatch[1]);
    if (!exportMatch[1]) return { type: 'export', file: null };
    if (files.length === 1 && /\.json$/i.test(files[0])) return { type: 'export', file: files[0] };
  }
  const detail = lower.match(/^(explain|fix|how do i fix|how to fix) (?:finding |issue |#)?(\d+)$/);
  if (detail) return { type: detail[1] === 'explain' ? 'explain' : 'fix', n: Number(detail[2]) };
  if (/^(?:fix|show recommendations)$/.test(lower)) return { type: 'fix', n: null };
  const show = lower.match(/^(?:(?:show|list) (?:my |all )?(?:(critical|high|medium|low)(?: severity)? )?)?(?:findings|results|issues)$/);
  if (show) return { type: 'show', severity: show[1] || null };
  if (/^verify(?:\s|$)/.test(lower)) return { type: 'verify' };

  const scan = text.match(/^(scan|policy-check|check|audit|analy[sz]e|review|inspect|look at)(?:\s+(.+))?$/i);
  if (scan) {
    const operands = scan[2] || '';
    if (!/^scan$/i.test(scan[1]) && /^(?:this (?:security )?policy|(?:security )?policies?)$/i.test(operands)) {
      return { type: 'scan', policy: true, paths: [] };
    }
    const paths = parsePaths(operands);
    const policy = /^policy-check$/i.test(scan[1]) || (!/^scan$/i.test(scan[1]) && paths.some((file) => /\.secpol$/i.test(file)));
    return { type: 'scan', policy, paths };
  }
  return { type: 'unknown', input: text };
}

export const NL_EXAMPLES = [
  'scan this project', 'scan C:\\Projects\\my-app', 'check this security policy',
  'show my findings', 'show high severity findings', 'explain finding 2',
  'how do I fix finding 2', 'export my report', 'check my QNX SDK',
  'show supported languages', 'clear results', 'help', 'exit',
];

function nlHelp(say) {
  say();
  say(tone('brand', 'Command examples'));
  say('  Scan       ', tone('muted', NL_EXAMPLES[0]), '  |  ', tone('muted', 'scan "./my project"'));
  say('  Review     ', tone('muted', NL_EXAMPLES[3]), '  |  ', tone('muted', NL_EXAMPLES[5]));
  say('  Remediate  ', tone('muted', NL_EXAMPLES[6]), '  |  ', tone('muted', 'verify'));
  say('  Workspace  ', tone('muted', NL_EXAMPLES[7]), '  |  ', tone('muted', NL_EXAMPLES[8]));
  say('  Reference  ', tone('muted', NL_EXAMPLES[9]), '  |  ', tone('muted', 'help'), '  |  ', tone('muted', 'exit'));
}

async function runSessionScan(session, { paths, policy, say }) {
  const targets = paths.length ? paths : ['.'];
  printHeader(policy ? 'Policy check' : 'Scan', targets, stdout);
  const started = Date.now();
  const collected = await collectFiles(targets);
  const loaded = await loadLocalSources(collected, false, say);
  if (policy) restrictToPolicies(loaded);
  if (!loaded.sources.length) {
    say(tone('warning', policy ? 'No .secpol policy files found under those paths.' : 'No scannable source files found. Run "show supported languages" for supported inputs.'));
    printCoverage(loaded, say);
    return;
  }
  const { findings } = analyzeStaticScan(loaded);
  const ordered = orderedFindings(findings);
  const label = `${policy ? 'policy-check' : 'scan'} ${targets.join(' ')}`;
  session.last = { findings, ordered, label };
  if (ordered.length) {
    say();
    say(tone('brand', 'Security findings'));
    displayFindings(ordered, { write: say, limit: 20 });
  }
  printScanSummary({ loaded, findings, ms: Date.now() - started }, say);
  if (findings.length) say('  ', tone('muted', 'Use "explain finding 1" for evidence and remediation.'));
}

async function handleIntent(session, intent, say) {
  switch (intent.type) {
    case 'empty': return true;
    case 'exit': say(tone('muted', 'Goodbye.')); return false;
    case 'help': nlHelp(say); return true;
    case 'clear': session.last = null; say(tone('success', 'Cleared.'), ' Session findings forgotten.'); return true;
    case 'languages': say(tone('brand', 'Supported file types')); displayLanguages(say); return true;
    case 'sdk': {
      const [qcc, sec] = await Promise.all([findSdkTool('qcc'), findSdkTool('secpolcompile')]);
      say(tone('brand', 'QNX SDK'));
      say('  qcc: ', tone(qcc ? 'success' : 'warning', qcc ? 'found' : 'NOT FOUND on PATH'), '. secpolcompile: ', tone(sec ? 'success' : 'warning', sec ? 'found' : 'NOT FOUND on PATH'), '.');
      say('Detection only. Compile validation requires an explicit guardian sdk --compile command outside chat.');
      return true;
    }
    case 'show': {
      if (!session.last) { say(tone('warning', 'No scan yet in this session.'), ' Try "scan this project".'); return true; }
      const { ordered } = session.last;
      if (!ordered.some((f) => !intent.severity || f.severity === intent.severity)) {
        say(tone('muted', intent.severity ? `No ${intent.severity} findings in the latest scan.` : 'The latest scan has no findings.'));
        return true;
      }
      say(tone('brand', 'Latest findings'));
      displayFindings(ordered, { write: say, severity: intent.severity });
      return true;
    }
    case 'explain':
    case 'fix': {
      if (!session.last) { say(tone('warning', 'No scan yet in this session.'), ' Try "scan this project".'); return true; }
      const { ordered } = session.last;
      if (intent.type === 'fix' && !intent.n) {
        say(tone('brand', 'Recommendations'));
        if (!ordered.length) say(tone('success', 'No findings to review.'));
        for (const [i, f] of ordered.entries()) {
          findingRow(say, f, i + 1);
          if (f.recommendation) say('    ', f.recommendation);
        }
        return true;
      }
      const f = ordered[(intent.n || 0) - 1];
      if (!f) { say(tone('warning', `Finding ${intent.n} is out of range.`), ` The latest scan has ${ordered.length} finding(s).`); return true; }
      say(tone('brand', `Finding ${intent.n}: `), f.title);
      findingRow(say, f, intent.n, { verbose: intent.type === 'explain' });
      if (intent.type === 'fix') {
        say('    ', tone('brand', 'Recommendation: '), f.recommendation || 'See the finding description.');
        explainVerification(say);
      }
      return true;
    }
    case 'export': {
      if (!session.last) { say('Nothing to export — scan something first.'); return true; }
      const file = intent.file || `guardian-report-${Date.now()}.json`;
      await writeOut(file, jsonText({ tool: 'guardian', version: CLI_VERSION, command: 'chat-export', exportedAt: new Date().toISOString(), label: session.last.label, findings: toJson(session.last.findings) }));
      say(tone('success', 'Report saved to '), tone('path', file), ` (${session.last.findings.length} finding(s)).`);
      return true;
    }
    case 'verify': {
      explainVerification(say);
      return true;
    }
    case 'scan': {
      if (!intent.paths.length && intent.policy) { say('Which policy? Give me a .secpol path, e.g. "check policy/security.secpol".'); return true; }
      if (!intent.paths.length) { say('Which path? Try "scan this project" or "scan src/driver.c".'); return true; }
      try {
        await runSessionScan(session, { paths: intent.paths, policy: intent.policy, say });
      } catch (e) {
        say(tone('error', 'Could not scan: '), e.message);
      }
      return true;
    }
    default: {
      say(tone('warning', 'Unsupported command: '), `"${intent.input || ''}"`);
      say(tone('muted', 'Guardian uses an offline command interpreter. Try one of these examples.'));
      nlHelp(say);
      return true;
    }
  }
}

// ---------------------------------------------------------------------------
// Interactive workspace: menu + offline command prompt on one readline loop.
// ---------------------------------------------------------------------------
function showMenu(say) {
  for (const [section, items] of [
    ['Scan', [[1, 'Scan a file'], [2, 'Scan a directory'], [3, 'Audit QNX security policies']]],
    ['Review', [[4, 'Explain a finding'], [5, 'Show recommendations'], [6, 'Verify a fix'], [7, 'Export a JSON report']]],
    ['Tools', [[8, 'Check the QNX SDK'], [9, 'List supported file types'], [10, 'Show command examples'], [0, 'Exit']]],
  ]) {
    say();
    say(tone('brand', section));
    for (const [number, label] of items) say('  ', tone('muted', String(number).padStart(2)), '  ', label);
  }
}

function explainVerification(say) {
  say();
  say(tone('brand', 'Verify a fix'));
  say('  Before editing');
  say('    ', tone('path', 'guardian scan ./before --save-baseline baseline.json'));
  say('  After editing');
  say('    ', tone('path', 'guardian verify ./after --baseline baseline.json'));
  say('  ', tone('muted', 'Keep the same relative paths and scan settings. Missing or skipped files are not verifiable.'));
  say('  ', tone('muted', 'Exit 2 means findings remain, were added, or could not be verified.'));
}

async function cmdInteractive({ chatOnly = false } = {}) {
  if (!chatOnly && !process.stdin.isTTY) {
    err('Refusing: interactive mode needs a terminal. Use `guardian scan PATH`, `guardian chat < input.txt`, or `guardian help`.');
    return 1;
  }
  const say = stdout.line;
  const session = { last: null };
  printHeader(chatOnly ? 'Chat' : 'Interactive workspace', [], stdout);
  say(tone('muted', 'Local-only workspace (offline command interpretation, not AI).'));
  if (chatOnly) nlHelp(say);
  else showMenu(say);
  const runIntent = async (intent) => {
    try {
      return await handleIntent(session, intent, say);
    } catch (error) {
      say(tone('error', 'Could not do that: '), error.message);
      return true;
    }
  };
  const runLine = (line) => {
    if (line.length <= MAX_CHAT_LINE) return runIntent(interpretNL(line));
    say(tone('warning', `Command exceeds the ${MAX_CHAT_LINE}-character limit.`));
    return true;
  };

  if (!process.stdin.isTTY) {
    process.stdin.setEncoding('utf8');
    let line = '';
    let tooLong = false;
    try {
      for await (const chunk of process.stdin) {
        const parts = chunk.split('\n');
        for (let index = 0; index < parts.length; index++) {
          if (!tooLong && parts[index].length + line.length <= MAX_CHAT_LINE) line += parts[index];
          else tooLong = true;
          if (index === parts.length - 1) break;
          if (tooLong) say(tone('warning', `Command exceeds the ${MAX_CHAT_LINE}-character limit.`));
          else if (!await runLine(line)) return 0;
          line = '';
          tooLong = false;
        }
      }
      if (tooLong) say(tone('warning', `Command exceeds the ${MAX_CHAT_LINE}-character limit.`));
      else if (line) await runLine(line);
    } finally {
      process.stdin.destroy();
    }
    return 0;
  }

  const { createInterface } = await import('node:readline/promises');
  // Keep readline from reprinting pasted control characters in its terminal editor.
  const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: false });
  const closed = new AbortController();
  rl.once('close', () => closed.abort());
  const ask = (prompt) => rl.question(stdout.prompt(tone('brand', prompt), ' '), { signal: closed.signal });
  try {
    while (!closed.signal.aborted) {
      const line = await ask('guardian>');
      const command = line.trim();
      if (chatOnly || !/^\d+$/.test(command)) {
        if (!await runLine(line)) break;
        continue;
      }
      const choice = Number(command);
      if (choice === 0) {
        await runIntent({ type: 'exit' });
        break;
      }
      if (choice >= 1 && choice <= 3) {
        const answer = (await ask(choice === 3 ? 'policy path>' : 'path>')).trim();
        const file = answer.replace(/^(["'])(.*)\1$/, '$2');
        const target = file || (choice === 2 ? '.' : '');
        if (target.length > MAX_CHAT_LINE || terminalText(target) !== target) say('Invalid path.');
        else await runIntent({ type: 'scan', policy: choice === 3, paths: target ? [target] : [] });
      } else if (choice === 4) {
        const answer = (await ask('finding number>')).trim();
        if (/^\d+$/.test(answer)) await runIntent({ type: 'explain', n: Number(answer) });
        else say('Enter a finding number.');
      } else if (choice === 5) await runIntent({ type: 'fix', n: null });
      else if (choice === 6) explainVerification(say);
      else if (choice === 7) await runIntent({ type: 'export', file: null });
      else if (choice === 8) await runIntent({ type: 'sdk' });
      else if (choice === 9) await runIntent({ type: 'languages' });
      else if (choice === 10) { showMenu(say); nlHelp(say); }
      else say('Unknown option. Pick 0-10 or type a command like "scan this project".');
    }
  } catch (error) {
    if (!closed.signal.aborted) throw error;
  } finally {
    rl.close();
  }
  return 0;
}

async function main() {
  try {
    const { args, options } = terminalOptions(process.argv.slice(2));
    stderr = createTerminal(process.stderr, options);
    stdout = createTerminal(process.stdout, options);
    if (args.length === 1 && /^(?:--version|-V)$/.test(args[0])) {
      console.log(`guardian ${CLI_VERSION}`);
      return 0;
    }
    const { command, opts } = parseArgs(args);
    if (command === undefined) return await cmdInteractive();
    if (command === 'scan') return await cmdScan(opts, false);
    if (command === 'policy-check') return await cmdScan(opts, true);
    if (command === 'verify') return await cmdVerify(opts);
    if (command === 'sdk') return await cmdSdk(opts);
    if (command === 'languages') { printLanguages(opts); return 0; }
    if (command === 'chat') return await cmdInteractive({ chatOnly: true });
    return usage(['help', '--help', '-h'].includes(command));
  } catch (error) {
    err(tone('error', 'Error: '), error.message);
    return 1;
  }
}

function invokedAsMain(entry) {
  if (!entry) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (invokedAsMain(process.argv[1])) process.exitCode = await main();

function printLanguages(opts) {
  if (opts.json) {
    console.log(jsonText({ tool: 'guardian', version: CLI_VERSION, command: 'languages', languages: LANGUAGE_TABLE, deferred: LANGUAGE_DEFERRED }));
    return;
  }
  printHeader('Supported file types');
  displayLanguages(err);
}

function displayLanguages(write) {
  for (const lang of LANGUAGE_TABLE) {
    write();
    write('  ', tone('brand', lang.label), ' ', tone('muted', `(${lang.match})`));
    write('    ', lang.analysis);
  }
  write();
  write(tone('muted', LANGUAGE_DEFERRED));
  write(tone('muted', 'QNX source-policy mapping uses guardian-qnx.json.'));
}
