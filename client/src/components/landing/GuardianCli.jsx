import { useState } from 'react';
import { Check, ChevronDown, Copy, Download, Github, Terminal } from 'lucide-react';
import { Reveal } from './motion.jsx';

const RELEASE_BASE = 'https://github.com/dynatechdesigns-coder/threat-modeler/releases';
const TAG = 'guardian-cli-v1.1.0';
const ARCHIVE = 'dynatech-guardian-cli-1.1.0.tgz';
const GUIDE = 'https://github.com/dynatechdesigns-coder/threat-modeler/blob/guardian-cli-v1.1.0/docs/qnx/CLI.md';
const QUICK_START = [
  { label: 'Install the downloaded package', command: `npm install -g --offline ./${ARCHIVE}` },
  { label: 'Scan any project', command: 'guardian scan ./my-project' },
  { label: 'Open the offline workspace', command: 'guardian chat' },
];

const REFERENCE_COMMANDS = [
  { label: 'Audit security policy files', command: 'guardian policy-check ./policy' },
  { label: 'List supported languages', command: 'guardian languages' },
  { label: 'Save a baseline', command: 'guardian scan ./before --save-baseline baseline.json' },
  { label: 'Verify the rescan', command: 'guardian verify ./after --baseline baseline.json' },
];

const BENEFITS = [
  'Multi-language static scans',
  'QNX source and policy checks',
  'Offline workspace, plain-English commands',
  'Professional terminal output',
  'Remediation and baseline verification',
  'Windows and Linux support',
  'Zero external npm dependencies',
  'Local-only, no account or API key',
];

function Command({ label, command }) {
  const [copyStatus, setCopyStatus] = useState('');
  const copied = copyStatus === 'Copied to clipboard.';

  async function copy() {
    try {
      await navigator.clipboard.writeText(command);
      setCopyStatus('Copied to clipboard.');
    } catch {
      setCopyStatus('Clipboard unavailable. Select the command to copy it.');
    }
  }

  return (
    <li className="min-w-0 px-4 py-2.5 sm:px-5">
      <div className="flex items-center justify-between gap-3">
        <span className="text-sm font-medium text-slate-300">{label}</span>
        <button
          type="button"
          aria-label={`Copy command: ${label}`}
          onClick={copy}
          className="btn-ghost min-w-[5.25rem] shrink-0 px-2.5 py-1.5 text-xs focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400"
        >
          {copied ? <Check className="h-3.5 w-3.5" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <code className="mt-1 block break-words font-mono text-sm leading-relaxed text-cyan-300">{command}</code>
      <span role="status" className={copyStatus && !copied ? 'mt-1 block text-xs text-slate-400' : 'sr-only'}>
        {copyStatus}
      </span>
    </li>
  );
}

export default function GuardianCli() {
  return (
    <section id="guardian-cli" aria-labelledby="guardian-cli-title" className="scroll-mt-20 px-4 py-16 sm:px-8 sm:py-[4.5rem]">
      <Reveal className="text-center">
        <p className="text-sm font-semibold uppercase tracking-widest text-cyan-400">Command line</p>
        <h2 id="guardian-cli-title" className="mt-2 text-3xl font-semibold tracking-tight text-white sm:text-4xl">Guardian CLI</h2>
      </Reveal>

      <div className="mx-auto mt-7 grid max-w-6xl items-center gap-6 lg:grid-cols-2 lg:gap-8">
        <Reveal className="min-w-0">
          <p className="max-w-md text-base leading-relaxed text-slate-400">
            Static review for JavaScript, Python, PHP, IaC, and QNX source and policies — from your workstation or CI, fully offline.
          </p>
          <p className="mt-2 max-w-md text-sm leading-relaxed text-slate-500">
            The built-in workspace interprets a fixed set of plain-English commands locally. It is not generative AI and makes no network calls.
          </p>

          <ul className="mt-4 grid gap-x-4 gap-y-2 text-sm text-slate-300 sm:grid-cols-2">
            {BENEFITS.map((benefit) => (
              <li key={benefit} className="flex items-start gap-2">
                <Check className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" aria-hidden="true" />
                {benefit}
              </li>
            ))}
          </ul>

          <p className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-slate-400">
            <span className="font-mono font-semibold text-cyan-300">v1.1.0</span>
            <span>52.1 KiB</span>
            <span>Windows and Linux</span>
          </p>

          <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-2">
            <a href={`${RELEASE_BASE}/download/${TAG}/${ARCHIVE}`} className="btn-primary">
              <Download className="h-4 w-4" aria-hidden="true" />
              Download CLI
            </a>
            <a href={`${RELEASE_BASE}/tag/${TAG}`} className="btn-ghost">
              <Github className="h-4 w-4" aria-hidden="true" />
              GitHub Release
            </a>
            <a
              href={`${RELEASE_BASE}/download/${TAG}/SHA256SUMS.txt`}
              className="inline-block py-2 text-sm text-cyan-300 underline decoration-cyan-500/50 underline-offset-4 hover:text-cyan-200"
            >
              SHA-256 checksum
            </a>
          </div>
        </Reveal>

        <Reveal delay={0.08} className="min-w-0">
          <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950/90 shadow-xl">
            <div className="flex items-center gap-2 border-b border-slate-800 bg-slate-900/80 px-4 py-3 sm:px-5">
              <Terminal className="h-4 w-4 text-cyan-400" aria-hidden="true" />
              <h3 className="font-mono text-sm font-medium text-slate-200">Quick start</h3>
            </div>
            <ol className="divide-y divide-slate-800/80">
              {QUICK_START.map((entry) => <Command key={entry.command} {...entry} />)}
            </ol>
          </div>
        </Reveal>
      </div>

      <details className="card group mx-auto mt-5 max-w-6xl">
        <summary className="flex cursor-pointer list-none items-center justify-between gap-3 rounded-xl px-4 py-3 text-sm font-semibold text-slate-200 hover:text-white focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 [&::-webkit-details-marker]:hidden sm:px-5">
          View CLI documentation
          <ChevronDown className="h-4 w-4 shrink-0 text-cyan-400 transition-transform group-open:rotate-180" aria-hidden="true" />
        </summary>
        <div className="grid gap-5 border-t border-slate-800 p-4 text-sm leading-relaxed text-slate-400 sm:p-5 lg:grid-cols-2">
          <div className="min-w-0 space-y-4">
            <div>
              <h3 className="font-semibold text-white">Installation and compatibility</h3>
              <p className="mt-1">Run the install command from the download folder with Node.js 18.11 or later, then confirm with <code className="font-mono text-slate-200">guardian --version</code>. Installation was tested on Windows and Linux. The package declares zero external npm dependencies. If PowerShell blocks the npm-generated script, use <code className="font-mono text-slate-200">guardian.cmd</code>.</p>
            </div>
            <div>
              <h3 className="font-semibold text-white">Source and policy review</h3>
              <p className="mt-1">Scan local files, folders, or ZIP archives without an account or API key — nothing leaves your machine. Run <code className="font-mono text-slate-200">guardian languages</code> for the supported checks, and use <code className="font-mono text-slate-200">guardian chat</code> for the offline workspace: a fixed command interpreter with no shell action and no generative AI. Keep relative paths consistent across baseline and rescan.</p>
            </div>
            <div>
              <h3 className="font-semibold text-white">CI exit codes</h3>
              <dl className="mt-1 space-y-1">
                <div className="flex gap-3"><dt className="font-mono text-cyan-300">0</dt><dd>Clean scan or successful verification.</dd></div>
                <div className="flex gap-3"><dt className="font-mono text-cyan-300">1</dt><dd>Invalid input or an execution error.</dd></div>
                <div className="flex gap-3"><dt className="font-mono text-cyan-300">2</dt><dd>Findings detected, new findings, or incomplete verification.</dd></div>
              </dl>
            </div>
          </div>
          <div className="min-w-0">
            <ol className="divide-y divide-slate-800 rounded-lg border border-slate-800 bg-slate-950/80">
              {REFERENCE_COMMANDS.map((entry) => <Command key={entry.command} {...entry} />)}
            </ol>
            <p className="mt-3"><code className="font-mono text-slate-200">guardian sdk</code> detects host tools such as <code className="font-mono text-slate-200">qcc</code> and <code className="font-mono text-slate-200">secpolcompile</code>. Opt-in compilation uses <code className="font-mono text-slate-200">qcc</code>. Findings are static review flags. Target execution and policy enforcement remain unverified.</p>
            <a href={GUIDE} className="mt-2 inline-block text-cyan-300 underline underline-offset-4 hover:text-cyan-200">Read the full CLI guide on GitHub</a>
          </div>
        </div>
      </details>
    </section>
  );
}
