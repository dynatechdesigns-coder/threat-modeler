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

Do: Threat Report → Verify Fix → upload `action/guardian-test-fixed.c` →
Quick scan. Land on Compare.
Show: **2 fixed, 0 new, 0 remaining; risk 8 → 0.** Say: "matched by rule
identity, so moved lines can't fake a new finding."

## 2:30–3:00 — Honest close

Say: "Three QNX rules with 40+ regression tests, Quick/Deep modes, verified
QNX SDP 8.0 cross-compilation of both fixtures — and the limit: static
analysis only, no on-target runtime verification yet."

## If something fails live

- Scan stuck: the Active Scan page polls live logs; narrate them.
- No AI key: run Quick — deterministic, no network needed.
- Backup: open the previously completed baseline and verification reports
  and walk the Compare page statically.
