# Dynatech Guardian local QNX CLI

Host-side, local-first QNX security workflow. The CLI reuses Guardian's exact
scanner engines (`runStaticRules` with `QNX_RULES` + `QNX_SECPOL_RULES`,
`fileLoader`, `compareScans`) — it is the same detection, not a second
scanner. Source files are read from disk and **never uploaded**; the
production API is **never called**. Findings are review flags, not confirmed
vulnerabilities, exactly as in web reports.

## Setup (Windows PowerShell)

```powershell
cd server
node bin/guardian.mjs --help   # usage (exit 1, printed to stderr)
```

No install step is needed. (`npm` exposes the same entry as `guardian` via
the `bin` field in `server/package.json` after `npm link`, which is optional.)

## Commands

```powershell
# Scan C/C++/headers, .secpol policies, .zip archives, or whole directories
node bin/guardian.mjs scan ..\action\guardian-privilege.c
node bin/guardian.mjs policy-check ..\action\guardian-demo.secpol --json
node bin/guardian.mjs scan .\my-driver\ --include-tests

# Baseline a fixed tree, then verify a re-scan against it
node bin/guardian.mjs scan .\driver-fixed\ --save-baseline .\base.json
node bin/guardian.mjs verify .\driver-fixed\ --baseline .\base.json
```

Exit codes (CI-compatible): `0` = clean (scan: no findings; verify: nothing
remaining or added), `2` = findings remain, `1` = usage, I/O, or SDK error.
`--json` prints machine-readable findings to stdout; human text goes to
stderr so `guardian scan ... --json > report.json` stays parseable.

## QNX SDK validation (explicit opt-in only)

```powershell
# Detection only: reports whether qcc / secpolcompile exist on PATH.
node bin/guardian.mjs sdk

# Compile C files locally with the official SDP 8.0 toolchain.
# Binaries are built, never executed. Only allowlisted QNX targets accepted.
node bin/guardian.mjs sdk --compile .\driver.c --target gcc_ntox86_64
```

Behavior without a toolchain: detection reports `NOT FOUND`, and `--compile`
refuses before spawning anything. Guardian never installs or redistributes
the proprietary QNX SDK. A successful compile is build validation only —
it says nothing about security findings or runtime behavior. `.secpol`
compile validation via `secpolcompile` is intentionally not automated: the
auditor is a static review aid, and compiling a policy must stay a conscious
integrator step.

## How this complements the web platform

| Web (Quick/Deep Scan, Fix & Verify, PDF, dashboard) | CLI (`guardian`) |
|---|---|
| Server-side: OSV dependency check, Gemini AI review, R2 storage, history, sharing, PDF export | Local-only: deterministic static rules + policy auditor |
| Fix & Verify links a re-scan to a stored baseline report | `verify` compares a fresh scan against a saved `--save-baseline` JSON |
| GitHub Action + CI + badges | Exit codes (`0`/`2`/`1`) drop into any CI job or pre-commit hook |

## Limits

- Static analysis only: no QNX target boot, no binary execution, no runtime proof.
- `.secpol` support covers the documented subset in `qnxSecpol.js` (unrestricted
  attaches, `*` file types, `unlock`, unbounded ranges); the full QNX policy
  language is out of scope.
- Quick Scan parity: the CLI runs the rules layer (what Quick Scan runs
  minus dependency review). OSV, AI review, and PDF export stay server-side.
- Caps: 5,000 walked entries, 40 files per upload-equivalent, 300 KB per file,
  10 MB total — same bounds as the server loader. Symlinks are never followed.
