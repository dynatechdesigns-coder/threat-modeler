#!/usr/bin/env node
// Dynatech Guardian local QNX workflow CLI (host-side, local-first).
//
// Reuses the exact Guardian scanner engines (runStaticRules incl. QNX_RULES
// and QNX_SECPOL_RULES, fileLoader, compareVerifiedScans): no duplicate detectors.
// Default operation is entirely local: source files are read from disk,
// never uploaded, and the production API is never called.
//
//   guardian scan PATH [more paths...] [--json] [--out FILE] [--save-baseline FILE] [--include-tests]
//   guardian policy-check PATH [more paths...] [--json] [--out FILE]
//   guardian verify PATH [more paths...] --baseline FILE [--json]
//   guardian sdk [--compile PATH...] [--target TRIPLE]
//
// Exit codes (CI-compatible): 0 = clean (scan: no findings; verify: nothing
// remaining, added, or unverified), 2 = findings remain or verification is
// incomplete, 1 = usage, I/O, or SDK error.
import fs from 'node:fs/promises';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { loadSources, QNX_MAPPING_NAME } from '../src/services/scanner/agent/fileLoader.js';
import { analyzeStaticScan } from '../src/services/scanner/agent/staticScan.js';
import { compareVerifiedScans } from '../src/services/compare.js';

const CODE_EXTS = new Set(['c', 'cc', 'cpp', 'cxx', 'h', 'hpp', 'secpol']);
const MAX_WALK_ENTRIES = 5000;
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'vendor', '__pycache__', '.venv', 'venv', 'target', '.idea', '.vscode']);

const usage = () => {
  console.error(`Guardian local QNX workflow (static analysis only; findings are review flags, not confirmed exploits).

Usage:
  guardian scan PATH... [--json] [--out FILE] [--save-baseline FILE] [--include-tests]
  guardian policy-check PATH... [--json] [--out FILE]
  guardian verify PATH... --baseline FILE [--json]
  guardian sdk [--compile PATH...] [--target TRIPLE]

PATH may be a C/C++/H/HPP file, a .secpol policy, a .zip archive, or a
directory (scanned recursively). --json prints machine-readable findings to
stdout (human-readable text goes to stderr and the exit code). --save-baseline
writes a report JSON that a later verify run can compare against.`);
  process.exit(1);
};

const isFlag = (a) => a.startsWith('--');
const takeValue = (args, i) => {
  const v = args[i + 1];
  if (v === undefined || isFlag(v)) {
    console.error(`Missing value for ${args[i]}.`);
    process.exit(1);
  }
  return v;
};

function parseArgs(argv) {
  const [command, ...rest] = argv;
  const opts = { paths: [], json: false, out: null, saveBaseline: null, baseline: null, includeTests: false, compile: null, target: 'gcc_ntox86_64' };
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === '--json') opts.json = true;
    else if (a === '--include-tests') opts.includeTests = true;
    else if (a === '--out') { opts.out = takeValue(rest, i); i++; }
    else if (a === '--save-baseline') { opts.saveBaseline = takeValue(rest, i); i++; }
    else if (a === '--baseline') { opts.baseline = takeValue(rest, i); i++; }
    else if (a === '--compile') {
      opts.compile = [];
      while (i + 1 < rest.length && !isFlag(rest[i + 1])) opts.compile.push(rest[++i]);
    } else if (a === '--target') { opts.target = takeValue(rest, i); i++; }
    else if (a.startsWith('--')) { console.error(`Unknown option: ${a}`); usage(); }
    else opts.paths.push(a);
  }
  return { command, opts };
}

/** Collect files under PATH safely: no symlink following, skips hidden and
 *  build/dependency directories, caps total entries. Returns [{ key, path }]. */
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
  const walk = async (abs, depth) => {
    const st = await fs.lstat(abs);
    if (st.isSymbolicLink()) return;
    if (depth === 0) roots.push(st.isDirectory() ? abs : path.dirname(abs));
    if (st.isFile()) {
      const ext = abs.split('.').pop().toLowerCase();
      if (CODE_EXTS.has(ext) || /\.zip$/i.test(abs) || path.basename(abs) === QNX_MAPPING_NAME) addFile(abs);
      return;
    }
    if (!st.isDirectory() || depth > 25) return;
    const entries = await fs.readdir(abs, { withFileTypes: true });
    for (const e of entries) {
      if (files.length + 1 > MAX_WALK_ENTRIES) throw new Error(`Too many files (limit ${MAX_WALK_ENTRIES}); point at a smaller directory.`);
      if (e.name.startsWith('.') && e.name !== '.') continue;
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory() && SKIP_DIRS.has(e.name)) continue;
      await walk(path.join(abs, e.name), depth + 1);
    }
  };
  for (const input of inputs) {
    await walk(path.resolve(input), 0);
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
  return files.map(({ key, path: filePath }) => ({ key, originalName: path.relative(root, filePath).split(path.sep).join('/'), storage: 'local' }));
}

async function loadLocalSources(files, includeTests) {
  const loaded = await loadSources({
    files,
    readFile: (key) => fs.readFile(key),
    includeTests,
    log: (msg) => console.error(`[guardian] ${msg}`),
  });
  const { stats } = loaded;
  const skipped = (stats.tooLarge || 0) + (stats.unreadable || 0) + (stats.tests || 0);
  if (skipped > 0) console.error(`[guardian] skipped ${skipped} file(s) (oversized, unreadable, or test files; see --include-tests).`);
  return loaded;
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
  await fs.writeFile(file, text, 'utf8');
}

function printHuman(findings) {
  if (!findings.length) {
    console.error('No findings. Static analysis only: a clean scan is not proof of security.');
    return;
  }
  for (const f of findings) {
    console.error(`- [${f.severity}] ${f.ruleId || 'rule'} ${f.file}:${f.line} — ${f.title}`);
    if (f.qnxEvidence) {
      const { policyFile, policyLine, mappingFile, processType } = f.qnxEvidence;
      console.error(`  Policy ${policyFile}:${policyLine} · ${processType} · mapping ${mappingFile}\n  ${f.description}`);
    }
  }
}

/** scan: static rules over code (+ policy) sources. */
async function cmdScan(opts, onlyPolicy) {
  if (!opts.paths.length) { console.error('scan needs at least one PATH.'); usage(); }
  const collected = await collectFiles(opts.paths);
  const loaded = await loadLocalSources(collected, opts.includeTests);
  if (onlyPolicy) loaded.sources = loaded.sources.filter((s) => s.ext === 'secpol');
  if (!loaded.sources.length) {
    if (loaded.smartError) console.error(`[guardian] ${loaded.smartError}`);
    console.error(onlyPolicy ? 'No .secpol policy files found under the given paths.' : 'No scannable C/C++/policy files found under the given paths.');
    process.exit(1);
  }
  const { findings, ruleCoverage, qnxCoverage } = analyzeStaticScan(loaded);
  if (opts.json) console.log(JSON.stringify({ tool: 'guardian', command: onlyPolicy ? 'policy-check' : 'scan', findings: toJson(findings) }, null, 2));
  else printHuman(findings);
  if (opts.out) await writeOut(opts.out, JSON.stringify({ tool: 'guardian', findings: toJson(findings) }, null, 2));
  if (opts.saveBaseline) {
    await writeOut(opts.saveBaseline, JSON.stringify({ tool: 'guardian', kind: 'baseline', createdAt: new Date().toISOString(), findings: toJson(findings), ruleCoverage, qnxCoverage }, null, 2));
  }
  process.exit(findings.length ? 2 : 0);
}

/** verify: compare a fresh scan against a saved baseline report. */
async function cmdVerify(opts) {
  if (!opts.paths.length) { console.error('verify needs at least one PATH.'); usage(); }
  if (!opts.baseline) { console.error('verify needs --baseline FILE (a report saved with scan --save-baseline).'); usage(); }
  let baseline;
  try {
    baseline = JSON.parse(await fs.readFile(opts.baseline, 'utf8'));
  } catch {
    console.error(`Cannot read baseline report: ${opts.baseline}`);
    process.exit(1);
  }
  if (!Array.isArray(baseline?.findings)) { console.error('Baseline file is not a Guardian report (missing findings array).'); process.exit(1); }
  const collected = await collectFiles(opts.paths);
  const loaded = await loadLocalSources(collected, opts.includeTests);
  if (!loaded.sources.length) {
    throw new Error('Cannot verify: no scannable source files were loaded. Provide readable C/C++ or .secpol files, or a ZIP containing supported source files.');
  }
  const { findings, ruleCoverage, qnxCoverage } = analyzeStaticScan(loaded);
  const out = compareVerifiedScans(
    { status: 'completed', findings: baseline.findings, ruleCoverage: Array.isArray(baseline.ruleCoverage) ? baseline.ruleCoverage : [] },
    { status: 'completed', findings: toJson(findings), ruleCoverage, qnxCoverage },
  );
  if (opts.json) {
    console.log(JSON.stringify({ tool: 'guardian', command: 'verify', fixed: out.fixed.length, remaining: out.remaining.length, added: out.added.length, notVerifiable: out.notVerifiable.length, fixedFindings: out.fixed, remainingFindings: out.remaining, addedFindings: out.added, notVerifiableFindings: out.notVerifiable }, null, 2));
  } else {
    console.error(`Fixed: ${out.fixed.length}, remaining: ${out.remaining.length}, new: ${out.added.length}.`);
    for (const f of [...out.remaining, ...out.added]) console.error(`- [${f.severity}] ${f.ruleId || 'rule'} ${f.file}:${f.line} — ${f.title}`);
    console.error(`Not verifiable: ${out.notVerifiable.length}.`);
    for (const f of out.notVerifiable) console.error(`- ${f.file}:${f.line} — ${f.title}`);
  }
  process.exit(out.remaining.length || out.added.length || out.notVerifiable.length ? 2 : 0);
}

const ALLOWED_TARGETS = new Set(['gcc_ntox86_64', 'gcc_ntox86_64_cxx', 'gcc_ntox86_64_gpp', 'gcc_ntoaarch64le', 'gcc_ntoaarch64le_cxx', 'gcc_ntoaarch64le_gpp']);

/** sdk: detect official QNX SDP 8.0 tools; optionally compile (never execute). */
async function cmdSdk(opts) {
  const probe = (bin) => {
    const r = spawnSync(bin, ['--version'], { encoding: 'utf8', timeout: 15000 });
    return r.error ? null : `${bin} found`;
  };
  const qcc = probe('qcc');
  const secpolcompile = probe('secpolcompile');
  console.error(`qcc (QNX SDP 8.0 C/C++ compiler): ${qcc ?? 'NOT FOUND on PATH — compile validation unavailable'}`);
  console.error(`secpolcompile (QNX policy compiler): ${secpolcompile ?? 'NOT FOUND on PATH — policy compile validation unavailable'}`);
  if (!opts.compile?.length) {
    console.error('Detection only. Pass --compile <C files> to opt in to local compilation (binaries are built, never executed).');
    process.exit(qcc && secpolcompile ? 0 : 2);
  }
  if (!ALLOWED_TARGETS.has(opts.target)) { console.error(`Refusing unknown QNX target "${opts.target}". Allowed: ${[...ALLOWED_TARGETS].join(', ')}.`); process.exit(1); }
  const files = opts.compile.map((f) => path.resolve(f));
  for (const f of files) {
    if (!/\.(c|cpp|cc|cxx)$/i.test(f)) { console.error(`Refusing non-C/C++ input: ${f}`); process.exit(1); }
  }
  if (!qcc) { console.error('Refusing: qcc is not installed. Guardian never installs or redistributes the proprietary QNX SDK.'); process.exit(1); }
  const out = path.join(process.cwd(), `.guardian-qcc-${Date.now()}`);
  const args = ['-V', opts.target, '-o', out, ...files];
  console.error(`Running: qcc ${args.join(' ')} (local only; the binary is never executed)`);
  const r = spawnSync('qcc', args, { encoding: 'utf8', timeout: 120000 });
  console.error(`qcc exit code: ${r.status}`);
  if (r.stdout) console.error(r.stdout);
  if (r.stderr) console.error(r.stderr);
  try { await fs.rm(out, { force: true }); } catch { /* best effort cleanup */ }
  if (r.status !== 0) { console.error('Compilation failed: this is build validation, not a security verdict.'); process.exit(1); }
  console.error('Compilation succeeded (syntax/build validation only; says nothing about security or runtime behavior).');
}

async function main() {
  const { command, opts } = parseArgs(process.argv.slice(2));
  try {
    if (command === 'scan') await cmdScan(opts, false);
    else if (command === 'policy-check') await cmdScan(opts, true);
    else if (command === 'verify') await cmdVerify(opts);
    else if (command === 'sdk') await cmdSdk(opts);
    else usage();
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }
}

main();
