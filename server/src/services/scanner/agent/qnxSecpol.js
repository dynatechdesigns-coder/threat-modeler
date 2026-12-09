// QNX SDP 8.0 security-policy subset analyzer (static, read-only).
//
// Supported constructs (QNX System Security Guide, "Security policy language"):
//   type declarations, allow_attach (paths, wildcards, file-type prefixes),
//   allow A B:channel connect, allow T self:ability { ... } blocks with
//   numeric/named ranges, the nonroot/unlock options, and # comments.
// Everything else is ignored, never flagged: this is NOT a full policy
// language implementation, and findings say so.
//
// Each rule below cites the documented behavior it checks. Findings are
// review flags (medium), shaped exactly like the C/C++ QNX rules so they
// flow through Compare, Fix & Verify, reports and PDF unchanged.
const SECPOL = new Set(['secpol']);

// Policy comments start with # and run to end of line. The documented
// language has no string literals, so a # always starts a comment.
const stripComment = (line) => String(line).split('#')[0];

// True when line i sits inside an `allow ... self:ability { ... }` block:
// the nearest preceding allow-self-ability opener with no closing brace or
// statement terminator in between. The opening brace may sit on the allow
// line (documented style) or alone on the following line.
// Ability blocks are short by construction; cap the upward walk so a
// pathological file (e.g. no statement terminators) cannot turn the
// per-line check quadratic.
const MAX_LOOKBACK_LINES = 80;

function enclosingAbilityBlock(lines, i) {
  const codeAfter = (k) => {
    for (let j = k + 1; j < lines.length; j++) {
      const t = stripComment(lines[j] ?? '').trim();
      if (t) return t;
    }
    return '';
  };
  let depth = 0;
  for (let k = i; k >= 0 && i - k < MAX_LOOKBACK_LINES; k--) {
    const code = stripComment(lines[k] ?? '');
    if (/}/.test(code)) depth++;
    if (/\ballow\b.*\bself\s*:\s*ability\b/.test(code)) {
      if (code.includes('{')) return depth === 0;
      if (codeAfter(k).startsWith('{')) return depth === 0;
      return false;
    }
    if (/[{;]/.test(code)) {
      if (depth > 0 && code.includes('{')) depth--;
      else return false;
    }
  }
  return false;
}

export const QNX_SECPOL_RULES = [
  {
    id: 'qnx-policy-unrestricted-attach',
    title: 'Security policy attaches a channel to the entire namespace',
    severity: 'medium',
    category: 'Privilege Management',
    cwe: 'CWE-732',
    exts: SECPOL,
    // Docs: `allow_attach unrestricted_t /...;` attaches a channel to any
    // path (`...` = everything below). An unrestricted attach defeats the
    // path-confinement the policy is supposed to provide.
    re: /^\s*allow_attach\s+[A-Za-z_]\w*\s+\/\.\.\.\s*(\w+\s*)?;/,
    description:
      'This security policy attaches a channel to /... (the entire namespace), so the type may interpose on any path. An unrestricted attach defeats the path confinement a security policy is supposed to provide. This is flagged as a potential privilege-management concern for review, not a confirmed vulnerability.',
    recommendation:
      'Scope the attach to the exact paths the component needs (for example /dev/socket/* with a dedicated channel type) instead of the whole namespace, and re-check with secpolgenerate that nothing legitimate breaks.',
  },
  {
    id: 'qnx-policy-wildcard-filetype',
    title: 'Security policy allows any file type',
    severity: 'medium',
    category: 'Privilege Management',
    cwe: 'CWE-732',
    exts: SECPOL,
    // Docs: a file-type prefix of * (without a colon) allows any file type,
    // which "defeats the purpose of a security policy rule".
    re: /^\s*allow_attach\s+[A-Za-z_]\w*\s+\*\s*;/,
    description:
      'This security policy attach rule uses the * file-type prefix, which allows any file type. Per the QNX 8.0 docs this defeats the purpose of a security policy rule: the attach is no longer restricted to the intended file type. This is flagged as a potential privilege-management concern for review, not a confirmed vulnerability.',
    recommendation:
      'Name the exact file type the component needs (for example mount:/ for mount requests only) instead of the * wildcard, and re-check with secpolgenerate.',
  },
  {
    id: 'qnx-policy-unlocked-ability',
    title: 'Security policy leaves an ability unlocked',
    severity: 'medium',
    category: 'Privilege Management',
    cwe: 'CWE-732',
    exts: SECPOL,
    re: /^\s*unlock\b/,
    when: (line, ctx) => {
      const stripped = stripComment(line).trim();
      if (!/^\s*unlock\b/.test(stripped)) return false;
      const lines = Array.isArray(ctx?.lines) ? ctx.lines : [];
      const i = Number.isInteger(ctx?.i) ? ctx.i : 0;
      return enclosingAbilityBlock(lines, i);
    },
    description:
      'This security policy block unlocks an ability, letting the process change it at runtime away from what the policy grants. Per the QNX 8.0 docs, an unlocked ability remains unlocked irrespective of any other rules, and unlock never appears in secpolgenerate output: someone added it by hand. This is flagged as a potential privilege-management concern for review, not a confirmed vulnerability.',
    recommendation:
      'Remove unlock unless runtime reconfiguration is genuinely required; prefer fixed ranges (or named ranges resolved at boot) so the enforced policy stays exactly what was reviewed.',
  },
  {
    id: 'qnx-policy-unbounded-range',
    title: 'Security policy grants an unbounded ability range',
    severity: 'medium',
    category: 'Privilege Management',
    cwe: 'CWE-732',
    exts: SECPOL,
    // An ability range with an empty end (e.g. `setuid: 96-`) means "up to
    // the largest possible value" (docs). Only numeric starts count:
    // named ranges (identifiers like gpu_mem) are resolved at boot and
    // cannot be judged statically, so they are never flagged.
    re: /(?:^|[\s:,])(0[xX][0-9a-fA-F]+|\d+)-\s*(,|;|$)/,
    when: (line, ctx, m) => {
      const stripped = stripComment(line);
      if (!/(?:^|[\s:,])(0[xX][0-9a-fA-F]+|\d+)-\s*(,|;|$)/.test(stripped)) return false;
      const lines = Array.isArray(ctx?.lines) ? ctx.lines : [];
      const i = Number.isInteger(ctx?.i) ? ctx.i : 0;
      return enclosingAbilityBlock(lines, i);
    },
    description:
      'This security policy grants an ability range with no end (e.g. setuid: 96-), which per the QNX 8.0 docs means "up to the largest possible value". An unbounded range silently covers far more than the listed start. This is flagged as a potential privilege-management concern for review, not a confirmed vulnerability.',
    recommendation:
      'Close the range to exactly what the component needs (for example setuid: 96-99), or use a named range resolved at boot, and re-check with secpolgenerate.',
  },
];
