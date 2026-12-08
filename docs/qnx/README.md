# DynaTech Guardian — QNX 8.0 Security Scanner

A static security scanning tool for C/C++ code targeting QNX 8.0 (Neutrino).
Upload C sources, get QNX-specific findings with remediation guidance, fix the
code, and verify the fix with a baseline comparison.

**Scope honesty:** Guardian reads uploaded code as text and scans it with
deterministic rules (plus optional dependency and AI review). QNX SDP 8.0
**cross-compilation** of the bundled fixtures is verified (see
[VALIDATION.md](VALIDATION.md)); **runtime execution on a QNX target is not
verified.** Findings are review flags, not confirmed exploits.

## Features

- **3 QNX-specific detection rules** (`server/src/services/scanner/agent/qnxRules.js`):
  | Rule | What it flags |
  |---|---|
  | `qnx-shell-exec` (CWE-78, medium) | `system()` / `popen()` shell execution in C/C++ |
  | `qnx-threadctl-io` (CWE-250, medium) | `ThreadCtl()` with `_NTO_TCTL_IO` (I/O privilege), incl. calls split across lines; comment/string aware |
  | `qnx-ability-priv-grant` (CWE-269, medium) | `procmgr_ability()` granting `ABLE_PRIV` with `ALLOW` in one ability specification; DENY wins |
- **Quick Scan / Deep AI Scan** — multipart `scanMode` field on `POST /uploads`
  (`quick` or `deep`, default `deep`). Quick runs rules + dependency checks
  with zero AI calls; Deep adds AI review when the plan allows it. The Code
  Vault UI exposes a radio selector (Deep by default, Quick by default in
  verification mode).
- **Fix & Verify** — link a re-scan to its baseline (`baselineId`), then the
  Compare page shows fixed / new / remaining findings matched by `ruleId` +
  file (line moves don't fake "new").
- **QNX remediation guidance** — every QNX finding ships a C review example
  (e.g. `posix_spawn` with an explicit argv) shown on the Threat Report page
  and in the exported PDF. Examples are illustrative, not auto-patches.
- **Ownership security** — reports are owner-scoped; cross-user reads/updates
  404, shared-link result data is read-only, statuses are allowlisted.

## Architecture

```
upload (.c/.cpp/.h/.hpp, .zip) → fileLoader (text only, never executed)
  → staticRules + QNX_RULES → OSV dependency check → optional AI review
  → findings (title, ruleId, severity, file, line, snippet, source: rule|ai|osv)
  → Threat Report + PDF, Compare (baseline vs re-scan)
```

Key files:
- Scanner rules: `server/src/services/scanner/agent/qnxRules.js`,
  `server/src/services/scanner/agent/staticRules.js`
- Scan pipeline: `server/src/services/scanner/agent/index.js`,
  `server/src/services/scanRunner.js`
- Upload/mode/baseline: `server/src/controllers/upload.controller.js`
- Comparison: `server/src/services/compare.js` (mirrored in
  `client/src/lib/compare.js` — the two files must stay byte-identical)
- UI: `client/src/pages/CodeVault.jsx` (upload + mode selector),
  `client/src/pages/ThreatReport.jsx` (findings + Verify Fix),
  `client/src/pages/Compare.jsx`, `client/src/lib/fixes.js` (examples)

## Installation (local Guardian development)

```bash
# Server
cd server
npm install
# minimal .env: MONGODB_URI, JWT_SECRET, CLIENT_ORIGIN=http://localhost:5173
# optional AI: one of ANTHROPIC_API_KEY / OPENAI_API_KEY / GEMINI_API_KEY (+ AI_MODEL for openai/gemini)
# SCANNER_PROVIDER=agent (default)
npm run dev   # or: node src/server.js

# Client (new terminal)
cd client
npm install
# .env: VITE_API_URL=http://localhost:5000/api
npm run dev
```

## Demo in brief

1. Code Vault → upload `action/guardian-test.c` → Deep scan → Threat Report
   shows 2 findings, risk 8.
2. Threat Report → Verify Fix → upload `action/guardian-test-fixed.c` →
   Quick scan → Compare shows 2 fixed, 0 new, 0 remaining, risk 0.
3. Full talk track: [DEMO_SCRIPT.md](DEMO_SCRIPT.md). Reproducible compiler
   evidence: [VALIDATION.md](VALIDATION.md).

## Tests

```bash
cd server
node --test test/qnx-rules.test.mjs test/fixes.test.mjs \
  test/scan-modes.test.mjs test/scan-update.test.mjs \
  test/scan-access.test.mjs test/compare-guardian.test.mjs \
  test/finding-ruleid.test.mjs test/upload-baseline.test.mjs
```

No database or network needed for these suites.

## Limitations

- Only 3 QNX rules; no generic unsafe-C rules (`strcpy`, `sprintf`, …).
- No QNX SDK or QEMU integration; no on-target execution (see
  [VALIDATION.md](VALIDATION.md)).
- Deep AI review needs an API key and a permitting plan; otherwise the scan
  still completes with rules + dependency results.
- GitHub/demo/CI scan paths always use backend defaults (Deep), not the UI
  selector.
