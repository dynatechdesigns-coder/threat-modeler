# QNX SDP 8.0 Validation — Guardian fixtures

What is verified here: the two bundled C fixtures **cross-compile** with the
QNX SDP 8.0 toolchain for the x86-64 Neutrino target and produce valid ELF
binaries. What is **not** verified: booting or executing anything on a QNX
target (no QEMU run, no target deployment). Do not present Guardian as
runtime-tested on QNX.

## Environment

- QNX Software Development Platform 8.0, Windows host (`win64/x86_64`).
- Available `qcc` targets (from the toolchain install):
  `gcc_ntoaarch64le[_cxx|_gpp]`, `gcc_ntox86_64[_cxx|_gpp]` (default).
- Raw tool output is archived in `action/guardian-qnx-validation.txt`
  (machine-local install path redacted to `<QNX_SDP_ROOT>`).

## Reproducible procedure

Run from the repository `action/` directory with the SDP 8.0 environment
initialized (`QNX_HOST`, `QNX_TARGET` set per the SDP installation guide):

```bash
qcc -Vgcc_ntox86_64 -o guardian-test-qnx guardian-test.c
qcc -Vgcc_ntox86_64 -o guardian-test-fixed-qnx guardian-test-fixed.c
```

Inspect the outputs with the SDP-provided binutils (e.g. `objdump -f`):

```bash
objdump -f guardian-test-qnx
objdump -f guardian-test-fixed-qnx
```

## Observed results (2026-12-08)

| Binary | Source | Format | Architecture | Flags | Start address |
|---|---|---|---|---|---|
| `guardian-test-qnx` | `guardian-test.c` | elf64-x86-64 | i386:x86-64 | HAS_SYMS, DYNAMIC, D_PAGED | 0x650 |
| `guardian-test-fixed-qnx` | `guardian-test-fixed.c` | elf64-x86-64 | i386:x86-64 | HAS_SYMS, DYNAMIC, D_PAGED | 0x610 |

Both objects are dynamically-linked QNX Neutrino x86-64 binaries. The
generated binaries are **build artifacts, not submission content**: they are
excluded from Git (see `.gitignore`) and only the `.c` fixtures are tracked.

## Windows host CLI validation (2026-12-11)

Guardian's local CLI cross-compiled `action/guardian-test.c` on Windows with
QNX SDP 8.0. Run from the repository's `server/` directory in PowerShell with
the paths below adjusted for the local SDK installation.

```powershell
$qnxSdkRoot = 'C:\Users\user\qnx800'
$env:QNX_HOST = Join-Path $qnxSdkRoot 'host\win64\x86_64'
$env:QNX_TARGET = Join-Path $qnxSdkRoot 'target\qnx'
$env:Path = "$env:QNX_HOST\usr\bin;$env:Path"
node bin/guardian.mjs sdk --compile ..\action\guardian-test.c --target gcc_ntox86_64
```

The CLI reported `qcc exit code: 0` for `gcc_ntox86_64` and removed the
temporary output. The binary was never executed. The CLI detected
`secpolcompile.exe` on `PATH`. The separate host-side policy check below
used that executable directly.

## Windows host policy compilation

The integration checkpoint ran the installed QNX SDP 8.0 Windows host
`secpolcompile.exe -o <temporary-output> <policy-file>` against each fixture.
The command wrote an immutable binary policy for each input. See the
[QNX secpolcompile reference](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpolcompile.html).

| Input under `action/qnx-correlation/` | Exit code | Output size |
|---|---:|---:|
| `before/policy/driver.secpol` | 0 | 256 bytes |
| `after/policy/driver.secpol` | 0 | 256 bytes |
| `unrelated/policy/driver.secpol` | 0 | 256 bytes |

The temporary binaries were deleted after the check. No policy was applied
to a QNX target. Compilation validates the fixture policy files. Guardian's
source-to-policy mapping and target behavior still require separate review.

## Limitations

- Compile-only: no QNX target boot, no QEMU execution, no on-target test run.
- Only the two minimal fixtures were compiled, not scanned-project outputs.
- Findings from Guardian's static rules remain review flags; a clean compile
  says nothing about code security, and a flagged pattern says nothing about
  exploitability without target-context review.
