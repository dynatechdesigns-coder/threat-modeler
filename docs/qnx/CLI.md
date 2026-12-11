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

# Baseline the original tree, then verify the corrected tree at matching paths
node bin/guardian.mjs scan .\driver-before\ --save-baseline .\base.json
node bin/guardian.mjs verify .\driver-after\ --baseline .\base.json
```

Exit codes (CI-compatible): `0` = clean (scan: no findings; verify: nothing
remaining, added, or unverified), `2` = findings remain, new findings appeared,
or verification was incomplete, `1` = usage, no scannable inputs, I/O, or SDK error.
`--json` prints machine-readable findings to stdout; human text goes to
stderr so `guardian scan ... --json > report.json` stays parseable.

Scan whole project directories to keep relative identities consistent across
the baseline and rescan. For multiple loose paths, the CLI uses their common
directory as the root. ZIP entries retain their internal paths. The rescan
must cover the original path to confirm a fix. A legacy baseline saved without
coverage still shows matches, but needs to be recreated to confirm fixes.

## QNX source and policy correlation

Put `guardian-qnx.json` at the project root and declare the source, policy and
process type. The map records a deployment assumption supplied by the project.
Guardian does not infer that assumption from a filename or directory.

```json
{
  "bindings": [
    { "source": "src/driver.c", "policy": "policy/driver.secpol", "type": "sensor_t" }
  ]
}
```

Both paths are relative to the map. Scan the directory in the CLI or upload
one ZIP containing the map, source and policy in Code Vault. For web
verification, preserve the same paths in both archives. Separate ZIPs are
independent inputs. Duplicate paths, conflicting mappings and unsupported
grant forms cannot confirm a fix.

The first check uses the documented requirement that legacy
`ThreadCtl(_NTO_TCTL_IO, …)` requests require `io` subrange `0`. It reports
an explicit grant of `io:0-1` or `io:0,1` for the mapped type as broader than
this observed call. The supported policy subset is a single `io` ability
statement for a declared type, optionally with `nonroot`. A direct legacy
request for subrange `1` in a mapped source for the same type suppresses the
broader-grant finding. The check does not resolve indirect calls, macros,
other grant syntax or runtime type transitions. See the official
[ThreadCtl reference](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/t/threadctl.html),
[ability reference](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/abilities_reference.html), and
[policy language](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html).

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
- The shared loader accepts up to 400 source and mapping files, 300 KB per
  file and 10 MB total. The CLI skips symlinks encountered during its walk.
