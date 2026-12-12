# Dynatech Guardian — QNX 8.0 Security Scanner

A static security scanning tool for C/C++ code targeting QNX 8.0 (Neutrino).
Upload C sources, get QNX-specific findings with remediation guidance, fix the
code, and verify the fix with a baseline comparison.

For the signed-in judge walkthrough and submission copy, see
[Release and submission notes](RELEASE.md).

**Scope honesty:** Guardian reads uploaded code as text and scans it with
deterministic rules (plus optional dependency and AI review). QNX SDP 8.0
**cross-compilation** of the bundled fixtures is verified (see
[VALIDATION.md](VALIDATION.md)); **runtime execution on a QNX target is not
verified.** Findings are review flags, not confirmed exploits.

## Features

- **5 QNX-specific C/C++ detection rules** (`server/src/services/scanner/agent/qnxRules.js`):
  | Rule | What it flags |
  |---|---|
  | `qnx-shell-exec` (CWE-78, medium) | `system()` / `popen()` shell execution in C/C++ |
  | `qnx-threadctl-io` (CWE-250, medium) | `ThreadCtl()` with `_NTO_TCTL_IO` (level-0 I/O privilege), incl. calls split across lines; comment/string aware |
  | `qnx-threadctl-io-priv` (CWE-250, medium) | `ThreadCtl()` with `_NTO_TCTL_IO_PRIV` (level-1 I/O privilege); never double-reports with the level-0 rule |
  | `qnx-interrupt-attach` (CWE-250, medium) | `InterruptAttach()` / `InterruptAttachEvent()` / `InterruptAttachThread()` — the preferred call — (needs I/O privileges + `PROCMGR_AID_INTERRUPT`); comment/string aware |
  | `qnx-ability-priv-grant` (CWE-269, medium) | `procmgr_ability()` granting `ABLE_PRIV` with `ALLOW` in one ability specification; DENY wins |
- **QNX security-policy auditor** (`server/src/services/scanner/agent/qnxSecpol.js`, `.secpol` files):
  supported subset only — `type` declarations, `allow_attach` paths/wildcards,
  `allow A B:channel connect`, and `allow T self:ability { ... }` blocks with
  ranges, `nonroot`, and `unlock`. Flagged: unrestricted namespace attaches
  (`/...`), `*` file-type wildcards, `unlock`ed abilities, and unbounded
  numeric ranges (`96-` means up to the largest value). This is a documented
  subset, not the full QNX policy language; channel rules, named ranges and
  scoped attaches are intentional negatives (no finding). This is a static
  text review only: Guardian never runs `secpolgenerate` or `secpolcompile`,
  so a clean policy review is not proof the policy compiles or enforces.
  Like C findings, policy findings are privilege-review warnings, not
  confirmed vulnerabilities. Policy findings use the same finding shape, so
  reports, Compare, Fix & Verify and PDF work unchanged.
- **Quick Scan / Deep AI Scan** — multipart `scanMode` field on `POST /uploads`
  (`quick` or `deep`, default `deep`). Quick runs rules + dependency checks
  with zero AI calls; Deep adds AI review when the plan allows it. The Code
  Vault UI exposes a radio selector (Deep by default, Quick by default in
  verification mode).
- **Fix & Verify** — link a rescan to its baseline (`baselineId`). Compare
  matches findings by `ruleId` and file path. A missing finding is marked fixed
  only when the later scan recorded static-rule coverage for that path.
  Findings without that evidence appear as **Not verifiable**.
- **Source and policy correlation** — an explicit `guardian-qnx.json` map
  links a supported I/O request to its policy type. Reports show both source
  locations when the declared grant is broader than the observed call.
- **Local CLI** — `server/bin/guardian.mjs` (`scan`, `policy-check`, `verify`,
  opt-in `sdk` validation) reuses the same engines locally with CI exit
  codes. See [CLI.md](CLI.md).
- **QNX remediation guidance** — every QNX finding ships a C review example
  (e.g. `posix_spawn` with an explicit argv) shown on the Threat Report page
  and in the exported PDF. Examples are illustrative, not auto-patches.
- **Ownership security** — reports are owner-scoped; cross-user reads/updates
  404, shared-link result data is read-only, statuses are allowlisted.

## Architecture

```
upload (.c/.cpp/.h/.hpp, .secpol, .zip) → fileLoader (text only, never executed)
  → staticRules + QNX_RULES + QNX_SECPOL_RULES → OSV dependency check → optional AI review
  → findings (title, ruleId, severity, file, line, snippet, source: rule|ai|osv)
  → Threat Report + PDF, Compare (baseline vs re-scan)
```

Key files:
- Scanner rules: `server/src/services/scanner/agent/qnxRules.js`,
  `server/src/services/scanner/agent/qnxSecpol.js`,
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

For each verification upload below, copy the corrected fixture to a scratch
folder using the original fixture's filename. For projects uploaded as ZIP
archives, keep the same paths inside both archives.

1. Code Vault → upload `action/guardian-test.c` → Deep scan → Threat Report
   shows 2 findings, risk 8.
2. Threat Report → Verify Fix → upload the corrected copy named `guardian-test.c` →
   Quick scan → Compare shows 2 fixed, 0 new, 0 remaining, risk 0.
3. Third rule on demand: upload `action/guardian-ability.c` → 1 finding
   (`qnx-ability-priv-grant`, CWE-269), then verify with
   `action/guardian-ability-fixed.c` → 0 findings. These two fixtures are
   static-analysis fixtures (scanned, not QNX-compiled); the two-finding
   demo above is unchanged.
4. Full talk track: [DEMO_SCRIPT.md](DEMO_SCRIPT.md). Reproducible compiler
   evidence: [VALIDATION.md](VALIDATION.md).
5. Privilege pair (optional): upload `action/guardian-privilege.c` → 2
   findings (`qnx-threadctl-io-priv` + `qnx-interrupt-attach`), then verify
   with `action/guardian-privilege-fixed.c` → 0 findings. Policy pair
   (optional): upload `action/guardian-demo.secpol` → 4 findings, then
   `action/guardian-demo-fixed.secpol` → 0 findings. All four fixtures are
   static-analysis fixtures (scanned, not QNX-compiled).

## Tests

```bash
cd server
node --test test/qnx-rules.test.mjs test/qnx-secpol.test.mjs \
  test/fixes.test.mjs test/scan-modes.test.mjs \
  test/scan-update.test.mjs test/scan-access.test.mjs \
  test/compare-guardian.test.mjs test/finding-ruleid.test.mjs \
  test/upload-baseline.test.mjs
```

No database or network needed for these suites.

## Limitations

- 5 QNX C/C++ rules plus 4 security-policy checks (documented subset only),
  plus 1 source-policy correlation check driven by an explicit
  `guardian-qnx.json` map;
  no generic unsafe-C rules (`strcpy`, `sprintf`, …), and no claim to cover
  the full QNX policy language.
- Host-side compilation only: the CLI offers an opt-in `guardian sdk`
  check that locates the installed SDP 8.0 toolchain and can invoke `qcc`
  on request — binaries are built, never executed. There is no QEMU or
  on-target execution, and `.secpol` compilation is deliberately never
  automated (see [VALIDATION.md](VALIDATION.md)).
- Deep AI review needs an API key and a permitting plan; otherwise the scan
  still completes with rules + dependency results.
- GitHub/demo/CI scan paths always use backend defaults (Deep), not the UI
  selector.
