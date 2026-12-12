# Dynatech Guardian — 3-minute hackathon demo

Total: ~3:00. Backend + frontend running locally (see
[README.md](README.md)). Use Quick Scan if the network/AI is unavailable;
Deep AI Scan when the plan and API key allow it.

## 0:00–0:30 — The problem and the upload

Say: "QNX 8.0 C code fails in specific ways — shell execution, I/O privilege
requests, over-broad ability grants. Guardian flags exactly those."
Do: Code Vault → upload `action/guardian-test.c` (7 lines: `ThreadCtl` +
`system`) → Upload and start scan.

## 0:30–1:30 — The Threat Report

Show: 2 findings, risk 8 — `qnx-shell-exec` (CWE-78) and `qnx-threadctl-io`
(CWE-250), each with file, line, snippet, and recommendation.
Open one card: point at the C remediation example (`posix_spawn` with an
explicit argv). Note: "examples to adapt, not auto-patches."

## 1:30–2:30 — Fix & Verify

Do: Copy `action/guardian-test-fixed.c` to a scratch folder as `guardian-test.c`.
Then select Threat Report → Verify Fix, upload the corrected copy, and run
Quick Scan. Land on Compare.
Show: **2 fixed, 0 new, 0 remaining; risk 8 → 0.** Say: "matched by rule
identity, so moved lines can't fake a new finding."

## Optional extension — the third rule (+1:00, only if asked)

Do: Code Vault → upload `action/guardian-ability.c` → 1 finding
(`qnx-ability-priv-grant`, CWE-269: ALLOW + ABLE_PRIV in one specification).
Then Verify Fix with a scratch copy of `action/guardian-ability-fixed.c`
named `guardian-ability.c` → 0 findings (DENY wins, only the needed I/O
ability allowed).
Say: "Static-analysis fixtures, not QNX-compiled — the compiled pair stays
the main demo."

## 2:30–3:00 — Honest close

Say: "Nine QNX detector rules with 60+ regression tests (5 C rules +
4 policy checks), plus one source-policy correlation check — Quick/Deep
modes, verified QNX SDP 8.0 cross-compilation of both C fixtures — and
the limit: static analysis only, no on-target runtime verification yet."

## If something fails live

- Scan stuck: the Active Scan page polls live logs; narrate them.
- No AI key: run Quick — deterministic, no network needed.
- Backup: open the previously completed baseline and verification reports
  and walk the Compare page statically.

## Optional cross-file I/O policy demo

From `server/`, run these commands with a writable location for the baseline:

```powershell
node bin/guardian.mjs scan ..\action\qnx-correlation\before --save-baseline .\io-baseline.json
node bin/guardian.mjs verify ..\action\qnx-correlation\after --baseline .\io-baseline.json
```

The baseline points to `src/driver.c:4` and `policy/driver.secpol:5` under
type `sensor_t`. The corrected policy narrows the grant to `io:0`. Verify
reports **1 fixed, 1 remaining, 0 new, 0 not verifiable** and exits `2` because
the existing I/O-request review flag remains. For the web demo, upload the
contents of each directory as its own ZIP with the same internal paths and
use Quick Scan followed by Verify Fix. The supplied mapping establishes a
declared relationship for static review. Both sample policies compiled on
the Windows QNX SDP 8.0 host. Target application remains unverified. See
[VALIDATION.md](VALIDATION.md).
