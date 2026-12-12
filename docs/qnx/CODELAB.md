# Dynatech Guardian CLI v1.1.0 — QNX Codelab

Hands-on static review of QNX Neutrino 8.0 sources and security policies
with the published offline CLI. About 15 minutes. Windows PowerShell and
native Linux paths are both covered.

What you will do: verify the release assets, install the CLI offline, scan
a C fixture (2 findings), audit a policy fixture (4 findings), run the
source-policy correlation baseline (1 fixed, 1 remaining), and list the
supported languages. No account, API key, network access, or QNX SDK is
required. Nothing is uploaded or executed.

## Prerequisites

- Node.js 18.11 or later and npm (`node --version`)
- A clone of this branch (fixtures live in `action/`):
  `git clone --branch review/qnx-security-audit
  https://github.com/dynatechdesigns-coder/threat-modeler.git`
- The two release assets, downloaded to one directory:
  - `dynatech-guardian-cli-1.1.0.tgz` —
    [download](https://github.com/dynatechdesigns-coder/threat-modeler/releases/download/guardian-cli-v1.1.0/dynatech-guardian-cli-1.1.0.tgz)
  - `SHA256SUMS.txt` —
    [checksum](https://github.com/dynatechdesigns-coder/threat-modeler/releases/download/guardian-cli-v1.1.0/SHA256SUMS.txt)
  - Release page:
    [guardian-cli-v1.1.0](https://github.com/dynatechdesigns-coder/threat-modeler/releases/tag/guardian-cli-v1.1.0)

## 1. Verify and install (Windows PowerShell)

```powershell
cd <directory-with-both-assets>
Get-FileHash .\dynatech-guardian-cli-1.1.0.tgz -Algorithm SHA256
# Compare with SHA256SUMS.txt — they must match:
# a1553b4197819345c74c027690765607e308cd5adffbbf58b40716d33c806698
npm install -g --offline .\dynatech-guardian-cli-1.1.0.tgz
guardian --version   # guardian 1.1.0
```

If PowerShell blocks the npm-generated shim, use `guardian.cmd` instead
of `guardian` in the commands below.

## 1. Verify and install (Linux Bash)

```bash
cd <directory-with-both-assets>
sha256sum --check SHA256SUMS.txt   # must report OK
npm install -g --offline ./dynatech-guardian-cli-1.1.0.tgz
guardian --version   # guardian 1.1.0
```

A fully isolated native-Linux run (scratch npm prefix, JSON assertions)
is scripted in [VERIFY-LINUX.md](VERIFY-LINUX.md).

## 2. Scan a C fixture

From the repository checkout (paths below are relative to its root):

```powershell
guardian scan .\action\guardian-test.c --no-color
```

```bash
guardian scan ./action/guardian-test.c --no-color
```

Expected — exit code `2`, 2 medium findings:

- `guardian-test.c:5 | qnx-threadctl-io | CWE-250` (level-0 I/O privilege)
- `guardian-test.c:6 | qnx-shell-exec | CWE-78` (`system()` call)

## 3. Audit a policy fixture

```powershell
guardian policy-check .\action\guardian-demo.secpol --no-color
```

```bash
guardian policy-check ./action/guardian-demo.secpol --no-color
```

Expected — exit code `2`, 4 medium findings: unbounded ability range,
unlocked ability, wildcard file type, unrestricted namespace attach
(`qnx-policy-unbounded-range`, `qnx-policy-unlocked-ability`,
`qnx-policy-wildcard-filetype`, `qnx-policy-unrestricted-attach`).
A clean policy review is not proof the policy compiles or enforces —
Guardian never runs `secpolcompile`; compiling a policy stays a conscious
integrator step (see [VALIDATION.md](VALIDATION.md)).

## 4. Correlate source and policy, then verify the fix

```powershell
guardian scan .\action\qnx-correlation\before --save-baseline .\base.json --no-color
guardian verify .\action\qnx-correlation\after --baseline .\base.json --no-color
```

```bash
guardian scan ./action/qnx-correlation/before --save-baseline ./base.json --no-color
guardian verify ./action/qnx-correlation/after --baseline ./base.json --no-color
```

Expected — the scan reports 1 medium (`qnx-threadctl-io` at
`src/driver.c:4`) plus 1 low correlation finding
(`qnx-policy-io-broader-than-request`: the mapped `sensor_t` grant is
broader than the observed call, policy location
`policy/driver.secpol:5`). Verification reports **1 fixed, 1 remaining,
0 new, 0 not verifiable**: the corrected policy narrows the grant to
`io:0` while the original I/O-request review flag stays open. Keep the
same relative paths in both trees; the `guardian-qnx.json` map is a
project-supplied assumption, not an inference. Delete `base.json` when
done — it is your scratch file.

## 5. List supported languages and try the workspace

```powershell
guardian languages
guardian chat
```

`languages` shows the v1.1.0 scope (QNX C/C++ and `.secpol` plus
JavaScript/TypeScript, Python, PHP, shell, Dockerfiles, GitHub Actions,
Terraform, Kubernetes manifests, environment files). `chat` opens the
offline workspace: a fixed command interpreter (`scan`, `explain finding
2`, `export`, …) with no shell action and no generative AI. Type `exit`
to leave.

## What this does not prove

Static review flags only. Cross-compiling the fixtures with QNX SDP 8.0
`qcc` is documented in [VALIDATION.md](VALIDATION.md); no QNX target was
booted, no binary was executed, and no policy was applied to a target.
A clean scan is not proof of security. The bundled fixtures and the
synthetic credentials in `server/scan-samples/` are intentional test
inputs — see the fixtures disclaimer in the root README.
