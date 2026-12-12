# Guardian QNX validation evidence — index

Authentic artifacts only. Each entry states what it proves and where it
lives. Nothing here claims QNX target execution.

## Compiler and policy validation (QNX SDP 8.0, Windows host)

| Artifact | What it proves |
|---|---|
| [VALIDATION.md](VALIDATION.md) | Reproducible `qcc -Vgcc_ntox86_64` procedure, observed ELF results, `guardian sdk --compile` run (`qcc exit code: 0`), and the `secpolcompile.exe` exit-`0` table for all three correlation policies |
| [../../action/guardian-qnx-validation.txt](../../action/guardian-qnx-validation.txt) | Raw SDP target list and `objdump -f` output for both fixture binaries (machine-local path redacted to `<QNX_SDP_ROOT>`) |
| `action/guardian-test-qnx`, `action/guardian-test-fixed-qnx` | Generated Neutrino x86-64 binaries — deliberately **not** tracked (see `.gitignore`); reproducible from the tracked `.c` fixtures via the VALIDATION.md commands |

## Release and cross-platform evidence (CLI v1.1.0)

| Artifact | What it proves |
|---|---|
| [Release `guardian-cli-v1.1.0`](https://github.com/dynatechdesigns-coder/threat-modeler/releases/tag/guardian-cli-v1.1.0) | Published tarball + `SHA256SUMS.txt` as downloadable assets |
| `artifacts/guardian-cli-v1.1.0/SHA256SUMS.txt`, `dynatech-guardian-cli-1.1.0.tgz` | Local copies of the published assets (reference only; verify against the release page) |
| `artifacts/guardian-cli-v1.1.0/RELEASE-NOTES.md` | What changed since v1.0.0, install command, offline guarantees |
| `artifacts/guardian-cli-v1.1.0/VERIFY-LINUX.md` | Isolated native-Linux install-and-verify procedure with JSON assertions (exit codes, rule IDs, `1 fixed / 1 remaining` correlation result) |
| Git tag `guardian-cli-v1.1.0` | Points at the release commit; fetch it to inspect the exact released tree |

## Test evidence (re-runnable, no DB or network)

```bash
cd server
node --test test/qnx-rules.test.mjs test/qnx-secpol.test.mjs \
  test/qnx-pipeline.test.mjs test/guardian-v11.test.mjs \
  test/fixes.test.mjs test/scan-modes.test.mjs \
  test/scan-access.test.mjs test/compare-guardian.test.mjs \
  test/finding-ruleid.test.mjs test/upload-baseline.test.mjs
```

147 test cases across the QNX-relevant suites; see
[README.md](README.md) for the full list.

## Not held (gaps, not claims)

- No screenshots of SDK runs, Threat Report, Compare, or PDF output.
- No demo recording (the only video link in the repo belongs to the
  earlier Threat Modeler submission).
- No raw `secpolcompile` log — only the exit-code/output-size table in
  VALIDATION.md.
- No signed-in hosted smoke record on the final Guardian pair; see
  [RELEASE.md](RELEASE.md) and [HOSTED_PREFLIGHT.md](HOSTED_PREFLIGHT.md)
  for the pending steps.

Do not present Guardian as runtime-tested on QNX. Findings are review
flags; a clean compile says nothing about code security.
