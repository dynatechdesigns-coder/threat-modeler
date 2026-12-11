// QNX 8.0 security rules for C/C++ source and configuration files.
// Same rule shape as staticRules.js and infraRules.js:
// { id, title, severity, category, cwe, exts, re, when?, description, recommendation }.
// `when(line, ctx, match)` gets ctx = { i, lines, code, kind, path, ext, ... }.

const C_LIKE = new Set(['c', 'cc', 'cpp', 'cxx', 'h', 'hpp']);

export const QNX_EXTS = C_LIKE;

// Minimal forward scanner for C/C++ source text. Tracks /* */ block
// comments across fragments, and "..." / '...' literals (with backslash
// escapes) so comment markers inside them are not treated as comments.
// feed() returns the fragment with comments removed and string/char
// literal contents blanked, so neither can supply call punctuation.
// Feed whole lines with endOfLine=true so an unterminated quote cannot
// swallow the rest of the file (C strings cannot span lines without
// a backslash continuation).
function createCodeScanner() {
  let inBlock = false;
  let inString = false;
  let inCharLit = false;
  let lineComment = false;

  function feed(fragment, endOfLine = false) {
    lineComment = false;
    let code = '';
    for (let p = 0; p < fragment.length; p++) {
      const ch = fragment[p];
      const next = fragment[p + 1];
      if (inBlock) {
        if (ch === '*' && next === '/') {
          inBlock = false;
          p++;
        }
        continue;
      }
      if (inString || inCharLit) {
        // Blank literal contents (one space per char) so punctuation inside
        // strings can never satisfy the call-pattern regex. State tracking
        // is unchanged, so comment markers inside strings are still ignored.
        code += ' ';
        if (ch === '\\' && p + 1 < fragment.length) {
          code += ' ';
          p++;
        } else if (inString && ch === '"') {
          inString = false;
        } else if (inCharLit && ch === "'") {
          inCharLit = false;
        }
        continue;
      }
      if (ch === '/' && next === '/') {
        lineComment = true;
        break; // line comment: drop the rest of this fragment
      }
      if (ch === '/' && next === '*') {
        inBlock = true;
        p++;
        continue;
      }
      if (ch === '"') {
        inString = true;
        code += ch;
        continue;
      }
      if (ch === "'") {
        inCharLit = true;
        code += ch;
        continue;
      }
      code += ch;
    }
    if (endOfLine && !fragment.endsWith('\\')) {
      inString = false;
      inCharLit = false;
    }
    return code;
  }

  // True when the end of the most recently fed text sits inside a block
  // comment, a line comment, or a string/char literal.
  function atCommentOrString() {
    return inBlock || inString || inCharLit || lineComment;
  }

  return { feed, atCommentOrString };
}

export const QNX_RULES = [
  {
    id: 'qnx-shell-exec',
    title: 'Potentially unsafe shell execution in C/C++',
    severity: 'medium',
    category: 'Injection',
    cwe: 'CWE-78',
    exts: C_LIKE,
    // system() and popen() only: the lookbehind keeps similarly named
    // functions (my_system, system_call, popen2) from matching.
    re: /(?<![\w$.])(?:system|popen)\s*\(/,
    description:
      'system() and popen() run their command through a shell. When any part of the command string contains untrusted input, an attacker can inject extra commands that run with the privileges of this process.',
    recommendation:
      'Avoid the shell where possible: use a process-launch API that takes an argument list without shell interpretation (for example posix_spawn or exec-family calls), pass only validated arguments, and never build a command string from untrusted input.',
  },
  {
    id: 'qnx-threadctl-io',
    title: 'Privileged hardware I/O access requested',
    severity: 'medium',
    category: 'Privilege Management',
    cwe: 'CWE-250',
    exts: C_LIKE,
    // The bare function name only: the lookbehind keeps similarly named
    // functions (my_ThreadCtl) from matching, and when() below verifies
    // that the call opens a paren with _NTO_TCTL_IO as the first argument,
    // whether on this line or on following lines.
    re: /(?<![\w$.])ThreadCtl\b/,
    // The name, "(" and first argument may each sit on their own line, so
    // join the rest of this line with the next substantive lines and check
    // the combined call text, carrying the code scanner state forward so a
    // /* opened here stays open across lines and strings stay strings.
    // Stops at the end of the statement so an unrelated "(" further down
    // cannot match. Reports at most one finding, anchored on the ThreadCtl
    // line, so multiline calls never duplicate.
    when: (line, ctx, m) => {
      const lines = Array.isArray(ctx?.lines) ? ctx.lines : [];
      const start = Number.isInteger(ctx?.i) ? ctx.i : 0;
      const scanner = createCodeScanner();
      // Replay earlier lines so /* */ state opened above is known; a match
      // inside a comment or string literal is not a call.
      for (let k = 0; k < start; k++) scanner.feed(lines[k] ?? '', true);
      scanner.feed(line.slice(0, m.index));
      if (scanner.atCommentOrString()) return false;
      let text = scanner.feed(line.slice(m.index + m[0].length));
      let added = 0;
      for (let k = start + 1; k < lines.length && added < 3 && k < start + 7; k++) {
        const raw = lines[k] ?? '';
        if (raw.trim() === '') continue;
        const c = scanner.feed(raw, true);
        if (c.trim() === '') continue;
        added++;
        text += '\n' + c;
        if (/[();]/.test(c)) break;
      }
      return /^[^();]*\(\s*_NTO_TCTL_IO\b/.test(text);
    },
    description:
      'ThreadCtl() with the _NTO_TCTL_IO command requests I/O privilege for the calling thread (permission to execute privileged hardware I/O instructions). A thread holding I/O privilege is a more valuable target: if the process is compromised, an attacker inherits direct hardware access. This is flagged as a potential security concern for review, not a confirmed vulnerability.',
    recommendation:
      'Apply least privilege: request hardware I/O privilege only where it is truly needed, keep it in a small dedicated thread or process, and avoid requesting it in processes that also handle untrusted input.',
  },
  {
    id: 'qnx-ability-priv-grant',
    title: 'Broad ability-management privilege granted',
    severity: 'medium',
    category: 'Privilege Management',
    cwe: 'CWE-269',
    exts: C_LIKE,
    // The bare function name only: the lookbehind keeps similarly named
    // functions (my_procmgr_ability) from matching, and when() below
    // verifies that one ability specification holds both the ALLOW
    // operation and the ABLE_PRIV ability, in either order and whether on
    // this line or on following lines.
    re: /(?<![\w$.])procmgr_ability\b/,
    // Join the rest of this line with the next substantive lines, carrying
    // the code scanner state forward so comments stay comments and strings
    // stay strings. Each comma-separated ability specification is then
    // judged strictly on its own: per the QNX 8.0 docs, one ability is a
    // single identifier-operation-domain argument ORed together, so only
    // tokens sharing one specification count as an explicit grant. Flags
    // are never joined across specifications, and DENY wins any tie.
    // Reports at most one finding, anchored on the procmgr_ability line.
    when: (line, ctx, m) => {
      const lines = Array.isArray(ctx?.lines) ? ctx.lines : [];
      const start = Number.isInteger(ctx?.i) ? ctx.i : 0;
      const scanner = createCodeScanner();
      // Replay earlier lines so /* */ state opened above is known; a match
      // inside a comment or string literal is not a call.
      for (let k = 0; k < start; k++) scanner.feed(lines[k] ?? '', true);
      scanner.feed(line.slice(0, m.index));
      if (scanner.atCommentOrString()) return false;
      let text = scanner.feed(line.slice(m.index + m[0].length));
      let added = 0;
      for (let k = start + 1; k < lines.length && added < 3 && k < start + 7; k++) {
        const raw = lines[k] ?? '';
        if (raw.trim() === '') continue;
        const c = scanner.feed(raw, true);
        if (c.trim() === '') continue;
        added++;
        text += '\n' + c;
        if (c.includes(';')) break;
      }
      // Extract the argument list with balanced-parenthesis tracking, so a
      // nested call cannot end the list early. The stripped text holds no
      // comments or string contents, so every paren here is real code.
      let depth = 0;
      let opened = false;
      let args = '';
      for (const ch of text) {
        if (!opened) {
          if (ch === '(') {
            opened = true;
            depth = 1;
          } else if (ch === ';' || !/\s/.test(ch)) {
            return false; // statement ended, or other code, before any call
          }
          continue;
        }
        if (ch === '(') depth++;
        else if (ch === ')') {
          depth--;
          if (depth === 0) break;
        } else if (ch === ';') {
          return false; // statement ended inside the call: not a whole call
        }
        args += ch;
      }
      if (!opened || depth !== 0) return false;
      // Split only at top-level commas: commas inside nested parentheses
      // belong to an inner call, not to separate ability specifications.
      const specs = [];
      let level = 0;
      let current = '';
      for (const ch of args) {
        if (ch === '(') level++;
        else if (ch === ')') level = Math.max(0, level - 1);
        if (ch === ',' && level === 0) {
          specs.push(current);
          current = '';
        } else {
          current += ch;
        }
      }
      specs.push(current);
      // Only tokens sharing one specification count: an explicit ALLOW
      // grant of ABLE_PRIV exists solely as identifier-operation-domain
      // ORed into a single argument. Separate arguments are never joined,
      // so op-only and ability-only arguments cannot imply a grant.
      for (const spec of specs.slice(1)) {
        const s = spec.replace(/\bPROCMGR_AID_EOL\b/g, '');
        if (!s.trim()) continue;
        const a = /\bPROCMGR_AOP_ALLOW\b/.test(s);
        const d = /\bPROCMGR_AOP_DENY\b/.test(s);
        const p = /\bPROCMGR_AID_ABLE_PRIV\b/.test(s);
        if (p && a && !d) return true;
      }
      return false;
    },
    description:
      'procmgr_ability() with PROCMGR_AOP_ALLOW for PROCMGR_AID_ABLE_PRIV grants ability-management privilege, which governs granting further privileges to the process. An over-broad grant widens what a compromised process can obtain. This is flagged as a potential privilege-management concern for review, not a confirmed vulnerability.',
    recommendation:
      'Apply least privilege: grant ABLE_PRIV only to trusted components that must manage abilities, prefer narrower abilities elsewhere, and review the grant against your QNX security policies.',
  },
  {
    id: 'qnx-threadctl-io-priv',
    title: 'Elevated hardware I/O privilege requested',
    severity: 'medium',
    category: 'Privilege Management',
    cwe: 'CWE-250',
    exts: C_LIKE,
    // Same call shape as qnx-threadctl-io, but _NTO_TCTL_IO_PRIV needs
    // ability level 1 (QNX 8.0 ThreadCtl docs): strictly more privileged
    // than _NTO_TCTL_IO, so it is flagged by its own rule. The \b after
    // IO in the other rule cannot match IO_PRIV, and this pattern cannot
    // match plain _NTO_TCTL_IO, so the two never double-report. The
    // multiline/comment/string handling mirrors qnx-threadctl-io exactly.
    re: /(?<![\w$.])ThreadCtl\b/,
    when: (line, ctx, m) => {
      const lines = Array.isArray(ctx?.lines) ? ctx.lines : [];
      const start = Number.isInteger(ctx?.i) ? ctx.i : 0;
      const scanner = createCodeScanner();
      for (let k = 0; k < start; k++) scanner.feed(lines[k] ?? '', true);
      scanner.feed(line.slice(0, m.index));
      if (scanner.atCommentOrString()) return false;
      let text = scanner.feed(line.slice(m.index + m[0].length));
      let added = 0;
      for (let k = start + 1; k < lines.length && added < 3 && k < start + 7; k++) {
        const raw = lines[k] ?? '';
        if (raw.trim() === '') continue;
        const c = scanner.feed(raw, true);
        if (c.trim() === '') continue;
        added++;
        text += '\n' + c;
        if (/[();]/.test(c)) break;
      }
      return /^[^();]*\(\s*_NTO_TCTL_IO_PRIV\b/.test(text);
    },
    description:
      'ThreadCtl() with the _NTO_TCTL_IO_PRIV command requests elevated (level 1) I/O privilege for the calling thread. A thread holding elevated I/O privilege is a more valuable target: if the process is compromised, an attacker inherits direct hardware access at the higher privilege level. This is flagged as a potential security concern for review, not a confirmed vulnerability.',
    recommendation:
      'Apply least privilege: prefer _NTO_TCTL_IO (level 0) where it suffices, request level 1 only where the hardware truly needs it, keep it in a small dedicated trusted component, and never request it in processes that also handle untrusted input.',
  },
  {
    id: 'qnx-interrupt-attach',
    title: 'Hardware interrupt handler attached',
    severity: 'medium',
    category: 'Privilege Management',
    cwe: 'CWE-250',
    exts: C_LIKE,
    // InterruptAttach() / InterruptAttachEvent() / InterruptAttachThread()
    // attach an ISR, event, or thread to a hardware interrupt. Per the QNX
    // docs this needs I/O privileges plus the PROCMGR_AID_INTERRUPT ability
    // (InterruptAttachThread is the preferred call), so every call site is
    // privilege-relevant. Comment/string-aware via the shared scanner state,
    // like the other ThreadCtl rule; the call itself is the finding
    // (no argument checks).
    re: /(?<![\w$.])InterruptAttach(Event|Thread)?\s*\(/,
    when: (line, ctx, m) => {
      const lines = Array.isArray(ctx?.lines) ? ctx.lines : [];
      const start = Number.isInteger(ctx?.i) ? ctx.i : 0;
      const scanner = createCodeScanner();
      for (let k = 0; k < start; k++) scanner.feed(lines[k] ?? '', true);
      scanner.feed(line.slice(0, m.index));
      return !scanner.atCommentOrString();
    },
    description:
      'InterruptAttach() attaches code to a hardware interrupt, which requires I/O privileges and the PROCMGR_AID_INTERRUPT ability. Interrupt handlers run in a privileged context, so a flaw here can compromise the whole system. This is flagged as a potential privilege-management concern for review, not a confirmed vulnerability.',
    recommendation:
      'Keep interrupt handlers minimal (signal an event, do the work in a thread), attach only interrupts the driver owns, and review the attaching process and its QNX security policy for least privilege.',
  },
];
