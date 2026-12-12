# DynaTech Guardian CLI v1.1.0

Host-side, local-first security review toolkit. The CLI reuses Guardian's exact
scanner engines (`runStaticRules` with `QNX_RULES` + `QNX_SECPOL_RULES`,
`fileLoader`, `compareVerifiedScans`) — it is the same detection, not a second
scanner. Source files are read from disk and **never uploaded**; the
production API is **never called**. No database, network connection, AI API key
or production credentials are needed. Findings are static review flags, not
confirmed vulnerabilities, exactly as in web reports.

## Setup (Windows PowerShell)

```powershell
cd server
node bin/guardian.mjs --version   # guardian 1.1.0
node bin/guardian.mjs help        # full usage (exit 0, printed to stdout)
bin\guardian.cmd scan .\driver.c  # Windows wrapper; no execution-policy change needed
```

Run the source checkout directly with Node.js 18.11 or later. The standalone
package has zero external npm dependencies. Install a downloaded tarball
offline with `npm install -g --offline ./dynatech-guardian-cli-1.1.0.tgz`.
Use `guardian.cmd` on Windows if PowerShell blocks the npm script shim.

To build a local tarball from the repository root, use a new staging directory:

```powershell
node server/bin/stage-guardian-package.mjs .guardian-cli-package
npm pack ./.guardian-cli-package --offline --ignore-scripts
```

The staging script copies only the CLI and its shared scanner modules.
`server/bin/guardian-package.json` supplies the standalone package version.
The backend package keeps its separate version and dependency lockfile.

## Commands

```powershell
# Scan source files, .secpol policies, .zip archives, or whole directories
node bin/guardian.mjs scan ..\action\guardian-privilege.c
node bin/guardian.mjs scan .\src\ --verbose --no-color
node bin/guardian.mjs policy-check ..\action\guardian-demo.secpol --json
node bin/guardian.mjs scan .\my-driver\ --include-tests

# Human output goes to stderr; machine output to stdout
node bin/guardian.mjs scan .\src\ --json > report.json

# Baseline the original tree, then verify the corrected tree at matching paths
node bin/guardian.mjs scan .\driver-before\ --save-baseline .\base.json
node bin/guardian.mjs verify .\driver-after\ --baseline .\base.json

# Briefing commands
node bin/guardian.mjs languages
node bin/guardian.mjs sdk [--compile .\driver.c --target gcc_ntox86_64]
node bin/guardian.mjs --version
```

Exit codes (CI-compatible): `0` = clean (scan: no findings; verify: nothing
remaining, added, or unverified), `2` = findings remain, new findings appeared,
or verification was incomplete, `1` = usage, no scannable inputs, I/O, or SDK
error. `--json` prints machine-readable findings to stdout; human-readable
text goes to stderr and the exit code, so
`guardian scan ... --json > report.json` stays parseable. In `--json` mode the
one-line session header still goes to stderr; stdout carries only JSON.

### Scan output and terminal settings

```text
DynaTech Guardian v1.1.0  /  Scan
----------------------------------------------------
Target  action/qnx-correlation/before

Security findings

  Medium findings
  - [1] MEDIUM   Privileged hardware I/O access requested
    src/driver.c:4 | qnx-threadctl-io | CWE-250

  Low findings
  - [2] LOW      Mapped QNX I/O grant includes an additional ability subrange
    src/driver.c:4 | qnx-policy-io-broader-than-request | CWE-250
    Policy policy/driver.secpol:5 | sensor_t | mapping guardian-qnx.json

Summary
  Scan complete | 2 finding(s)
  Severity: 0 critical | 0 high | 1 medium | 1 low
  Coverage: 2 file(s) analyzed
  Excluded entries: 0
  Files skipped during analysis: 0
  Duration: 22ms
  Next: Review the highest-severity findings first.
  Static review flags only. A clean scan is not proof of security.
  Run with --verbose for remediation and evidence.
```

Use `--verbose` or `explain finding NUMBER` in chat for descriptions,
recommendations, and redacted evidence. A finding keeps its number when a
chat result is filtered by severity. **Excluded entries** include unsupported
paths, excluded directories or links, and entries refused by the archive
reader. An excluded directory counts once and its contents are not visited.
**Files skipped during analysis** include test inputs, unreadable or oversized
candidates, content filtered as binary or bundled, and candidates beyond the
analysis cap. Unvisited archive entries are not counted. These diagnostics
go to stderr when `--json` is used.

- `--color=auto` is the default. Each output stream is checked independently.
  A supported Windows PowerShell, Windows Terminal, or Linux terminal shows
  color. Captured output stays plain. Auto mode honors nonempty `NO_COLOR`
  and `TERM=dumb`.
- `--color=always` forces color for human-readable text, including through a
  pipe and when `NO_COLOR` is set. `--color=never` disables it. `--no-color`
  wins over other color flags when combined.
- `--ascii` uses ASCII separators and escapes other non-ASCII characters in
  human-readable output. Dumb terminals and explicit `C` or `POSIX` locales
  select the fallback automatically.
- JSON stdout, reports, and baselines are independent of these flags and
  carry no terminal formatting. Redirect only stdout to capture JSON.
- If Windows PowerShell output is unexpectedly plain, run Guardian directly
  in the console rather than through a capture pipeline. Compare with
  `--color=always` to check whether the terminal renders ANSI colors.

## Interactive workspace

Run with no arguments in a terminal for a numbered menu (scan a file,
directory, or policy; explain a finding; recommendations; verify; export;
SDK; file types; help; exit). `guardian chat` opens the same session as a
command prompt. Both keep the latest scan in session memory for follow-up
questions. Without a terminal, bare `guardian` refuses instead of hanging;
`guardian chat < commands.txt` handles each line as it arrives and ends on
`exit` or EOF. Commands are limited to 4,096 characters.

## Natural-language commands (offline)

`chat` recognizes a fixed set of commands and common phrases. It works
offline. Supported examples:

- `scan this project` / `scan my current folder` / `scan "C:\Projects\my-app"`
- `check this security policy`
- `show my findings` / `show high severity findings`
- `explain finding 2` / `how do I fix finding 2`
- `export my report` · `check my QNX SDK` · `show supported languages`
- `clear results` · `help` · `exit`

Quote paths containing spaces. Relative paths such as `./my-project` and
`..\my-project` resolve from the working directory. A path is handled as
input to its command, even when its name includes `sdk` or `export`. Scanned
content is only evidence. Chat has no shell, source-editing or compilation
action. SDK checks only locate configured tool files. An explicit
`export report.json` creates a fresh JSON file and refuses to overwrite an
existing one.

## Supported languages (`guardian languages`)

| Files | Checks |
|---|---|
| C / C++ (`.c .cc .cpp .cxx .h .hpp`) | QNX privilege & IPC rules, dangerous calls, secrets |
| JavaScript / TypeScript (`.js .jsx .mjs .cjs .ts .tsx`) | Injection, XSS, crypto, hardcoded secrets |
| Python (`.py`) | Command injection, unsafe deserialization, secrets |
| PHP (`.php`) | Injection, unsafe deserialization, secrets |
| Shell (`.sh .bash`) | Pipe-to-shell downloads, permissive chmod |
| Dockerfile (`Dockerfile*`, `*.dockerfile`) | Unpinned images, root user, secrets, remote ADD |
| GitHub Actions (`.github/workflows/*.yml`) | pull_request_target checkout, script injection, token scope |
| Terraform (`.tf`) | Open ingress, public storage/DB, encryption, IAM wildcards |
| Kubernetes manifests (`.yml`/`.yaml` with `apiVersion` + `kind`) | Privileged pods, host access, root, secrets |
| QNX security policy (`.secpol`) | Unrestricted attaches, wildcard file types, unlocked abilities |
| Environment files (`.env*`) | Credential hygiene and redaction for recognized secret patterns |

Broader languages (java, go, rb, cs, rs, swift, vue, …) have no dedicated CLI
rules, so general-language expansion beyond this list is deferred — never
claimed. Before v1.1.0 only C/C++ and `.secpol` were accepted. Verified
vulnerable/corrected sample pairs live in `server/scan-samples/`.

## Remediation workflow (`verify`)

```powershell
node bin/guardian.mjs scan .\before\ --save-baseline .\base.json
# ... fix the code at the SAME relative paths ...
node bin/guardian.mjs verify .\after\ --baseline .\base.json
```

Save the baseline from the original source before making changes. A baseline
scan with findings returns exit `2` and still writes the file. Use the same
relative paths, scan roots and `--include-tests` setting for the rescan.
The result counts fixed, remaining, new and not-verifiable findings. A fix
requires comparable source coverage in both scans. Missing, renamed,
skipped or ambiguous inputs can leave a finding not verifiable, and QNX
correlation requires the corresponding mapping and policy evidence. A
v1.0 baseline with coverage remains supported. Older JSON reports without
coverage can match remaining findings. Recreate the baseline from the
original source if you need to confirm fixes.

## JSON and CI usage

```powershell
node bin/guardian.mjs scan .\src\ --json > report.json   # exit 2 if findings
node bin/guardian.mjs verify .\after\ --baseline .\base.json --json
```

`--out FILE` writes the JSON report to a file alongside human output. Report
and baseline paths must be new. Shell redirection follows your shell's own
file handling rules.
`--include-tests` also scans test/fixture files (skipped by default).
`--save-baseline` embeds rule and file coverage for later verification.

## Privacy guarantees

- Files are read from local disk only; nothing is uploaded, and no request
  leaves the machine (no telemetry, no update checks, no AI calls).
- Recognized credentials are redacted in scan evidence and exported reports.
  Redaction uses static patterns and cannot guarantee recognition of every
  possible secret. A label followed by a runtime-generated value is distinct
  from a literal embedded in source. Printing an actual private key can still
  expose it through runtime logs or captured stdout.
- Directory traversal skips symlinks, hidden children (except
  `.github/workflows` and `.env*`), dependency directories and build outputs.
  A single GitHub Actions file retains its `.github/workflows` identity.
- Local scan candidates are bounded by 5,000 visited entries, 25 directory
  levels, 300 KiB per ordinary file, 50 MiB per compressed ZIP and 20 MiB of
  retained candidates. Analysis still caps at 400 files and 10 MiB of source.
  Scan smaller groups if a limit is reached. Verification treats skipped
  coverage as unverified.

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
`ThreadCtl(_NTO_TCTL_IO, …)` requests need `io` subrange `0`. It reports an
explicit grant of `io:0-1` or `io:0,1` for the mapped type as broader than
this observed call. A direct legacy request for subrange `1` in a mapped
source for the same type suppresses the broader-grant finding. The check does
not resolve indirect calls, macros, other grant syntax or runtime type
transitions. See the official
[ThreadCtl reference](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/t/threadctl.html),
[ability reference](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/abilities_reference.html),
and
[policy language](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html).

## QNX SDK validation (explicit opt-in only)

```powershell
# Detection only: locates qcc / secpolcompile in QNX_HOST or on PATH.
node bin/guardian.mjs sdk

# Compile C files locally with the official SDP 8.0 toolchain.
# Binaries are built, never executed. Only allowlisted QNX targets accepted.
node bin/guardian.mjs sdk --compile .\driver.c --target gcc_ntox86_64
```

Detection checks for executable files without running them. Behavior without a toolchain: detection reports `NOT FOUND`, and `--compile`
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
- Findings are review flags. Severity reflects rule metadata, not exploitability
  in your deployment; triage before acting.
- `.secpol` support covers the documented subset in `qnxSecpol.js` (unrestricted
  attaches, `*` file types, `unlock`, unbounded ranges); the full QNX policy
  language is out of scope.
- Quick Scan parity: the CLI runs the rules layer (what Quick Scan runs
  minus dependency review). OSV, AI review, and PDF export stay server-side.
- The shared loader accepts up to 400 source and mapping files, 300 KB per
  file and 10 MB total. The CLI skips symlinks encountered during its walk.
- Offline command interpretation is keyword matching, not AI: it understands
  the documented instructions and says so when it does not.
