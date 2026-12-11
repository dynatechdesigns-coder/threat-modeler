import { useState } from 'react';
import { Check, Copy, Download, Github, Lock, Terminal } from 'lucide-react';
import { Reveal, SectionHeading } from './motion.jsx';

const RELEASE_BASE = 'https://github.com/dynatechdesigns-coder/threat-modeler/releases';
const TAG = 'guardian-qnx-v1.0.0';
const ARCHIVE = 'dynatech-guardian-cli-1.0.0.tgz';
const COMMANDS = [
  { label: 'Install the downloaded package', command: `npm install -g ./${ARCHIVE}` },
  { label: 'Scan a QNX project', command: 'guardian scan ./my-project' },
  { label: 'Audit security policy files', command: 'guardian policy-check ./policy' },
  { label: 'Save a baseline', command: 'guardian scan ./before --save-baseline baseline.json' },
  { label: 'Verify the rescan', command: 'guardian verify ./after --baseline baseline.json' },
  { label: 'Check for QNX SDK tools', command: 'guardian sdk' },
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
    <li className="min-w-0 px-4 py-3 sm:px-5">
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
      <code className="mt-2 block break-words font-mono text-sm leading-relaxed text-cyan-300">{command}</code>
      <span role="status" className={copyStatus && !copied ? 'mt-1 block text-xs text-slate-400' : 'sr-only'}>
        {copyStatus}
      </span>
    </li>
  );
}

export default function GuardianCli() {
  return (
    <section id="guardian-cli" className="scroll-mt-20 px-4 py-24 sm:px-8">
      <SectionHeading
        eyebrow="Command line"
        title="Guardian CLI"
        subtitle="Scan QNX source and security policies on your workstation or in CI. Your source files stay local."
      />

      <div className="mx-auto mt-14 grid max-w-6xl items-start gap-6 lg:grid-cols-2 lg:gap-8">
        <Reveal className="card min-w-0 p-5 sm:p-7">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-slate-400">
            <span className="font-mono font-semibold text-cyan-300">v1.0.0</span>
            <span>37.9 kB</span>
            <span>Zero external npm dependencies</span>
          </div>

          <div className="mt-5 flex flex-col gap-3 sm:flex-row sm:flex-wrap">
            <a href={`${RELEASE_BASE}/download/${TAG}/${ARCHIVE}`} className="btn-primary px-5 py-2.5">
              <Download className="h-4 w-4" aria-hidden="true" />
              Download CLI
            </a>
            <a href={`${RELEASE_BASE}/tag/${TAG}`} className="btn-ghost px-5 py-2.5">
              <Github className="h-4 w-4" aria-hidden="true" />
              GitHub Release
            </a>
          </div>
          <a
            href={`${RELEASE_BASE}/download/${TAG}/SHA256SUMS.txt`}
            className="mt-3 inline-block text-sm text-cyan-300 underline decoration-cyan-500/50 underline-offset-4 hover:text-cyan-200"
          >
            SHA-256 checksum
          </a>

          <div className="mt-6 space-y-5 border-t border-slate-800 pt-5 text-sm leading-relaxed text-slate-400">
            <div>
              <h3 className="font-semibold text-white">Windows and Linux</h3>
              <p className="mt-1">Installation was tested on both platforms. Install with Node.js and npm. If PowerShell blocks the npm-generated script, run <code className="font-mono text-slate-200">guardian.cmd</code> in place of <code className="font-mono text-slate-200">guardian</code>.</p>
            </div>
            <div className="flex items-start gap-3">
              <Lock className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" aria-hidden="true" />
              <div>
                <h3 className="font-semibold text-white">Local-first source privacy</h3>
                <p className="mt-1">Scan local files, directories, and ZIP archives without an account. The CLI reads source and policy files locally and does not upload them to Guardian.</p>
              </div>
            </div>
            <div>
              <h3 className="font-semibold text-white">QNX source and policy review</h3>
              <p className="mt-1">Scan C/C++ and audit supported <code className="font-mono text-slate-200">.secpol</code> rules. An explicit <code className="font-mono text-slate-200">guardian-qnx.json</code> mapping lets Guardian link supported privilege requests to their policy declarations. Compare a rescan with a saved baseline to see what was fixed, remains open, or cannot be verified.</p>
            </div>
          </div>
        </Reveal>

        <Reveal delay={0.08} className="min-w-0">
          <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950/90 shadow-xl">
            <div className="flex items-center gap-2 border-b border-slate-800 bg-slate-900/80 px-4 py-3 sm:px-5">
              <Terminal className="h-4 w-4 text-cyan-400" aria-hidden="true" />
              <h3 className="font-mono text-sm font-medium text-slate-200">Install and run</h3>
            </div>
            <ol className="divide-y divide-slate-800/80">
              {COMMANDS.map((entry) => <Command key={entry.command} {...entry} />)}
            </ol>
          </div>
        </Reveal>
      </div>

      <Reveal className="mx-auto mt-6 grid max-w-6xl gap-6 sm:grid-cols-2 lg:gap-8">
        <div className="card p-5 text-sm leading-relaxed text-slate-400 sm:p-6">
          <h3 className="font-semibold text-white">CI exit codes</h3>
          <dl className="mt-2 space-y-1.5">
            <div className="flex gap-3"><dt className="font-mono font-semibold text-cyan-300">0</dt><dd>Clean scan or successful verification.</dd></div>
            <div className="flex gap-3"><dt className="font-mono font-semibold text-cyan-300">2</dt><dd>Findings detected, new findings, or incomplete verification.</dd></div>
            <div className="flex gap-3"><dt className="font-mono font-semibold text-cyan-300">1</dt><dd>Invalid input or an execution error.</dd></div>
          </dl>
        </div>
        <div className="card p-5 text-sm leading-relaxed text-slate-400 sm:p-6">
          <h3 className="font-semibold text-white">Optional QNX SDK integration</h3>
          <p className="mt-2">Scanning runs without the SDK. <code className="font-mono text-slate-200">guardian sdk</code> checks for host tools such as <code className="font-mono text-slate-200">qcc</code> and <code className="font-mono text-slate-200">secpolcompile</code>. With an installed SDK, opt-in compilation uses <code className="font-mono text-slate-200">qcc</code>.</p>
          <p className="mt-2">Findings are static review flags. Policy enforcement and runtime behavior on a QNX target remain unverified.</p>
        </div>
      </Reveal>
    </section>
  );
}
