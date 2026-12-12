# Dynatech Guardian — QNX 8.0 Static Security Review

Dynatech Guardian helps developers review privilege use in QNX Neutrino 8.0
projects. It statically scans C/C++ sources and `.secpol` security policies
for QNX-specific risks — shell execution, I/O-privilege requests, interrupt
attachment, over-broad ability grants, and unsafe policy declarations —
then links source findings to the corresponding policy grants and verifies
fixes against a baseline.

This repository's QNX 8.0 contribution is the hackathon submission. It ships
two ways that share the exact same scanner engines:

- **Web scanner** — upload sources or ZIPs, review findings, verify fixes,
  export PDF: [dynatechguardian.vercel.app](https://dynatechguardian.vercel.app)
- **Offline CLI v1.1.0** — local-first toolkit, zero external npm
  dependencies, no account or API key:
  [release notes](https://github.com/dynatechdesigns-coder/threat-modeler/releases/tag/guardian-cli-v1.1.0) ·
  [tarball](https://github.com/dynatechdesigns-coder/threat-modeler/releases/download/guardian-cli-v1.1.0/dynatech-guardian-cli-1.1.0.tgz) ·
  [checksum](https://github.com/dynatechdesigns-coder/threat-modeler/releases/download/guardian-cli-v1.1.0/SHA256SUMS.txt)

## For hackathon judges (fastest path)

1. **Hands-on codelab** (Windows + Linux, published CLI, ~15 minutes):
   [docs/qnx/CODELAB.md](docs/qnx/CODELAB.md)
2. **Three-minute demo script** (web walkthrough with talk track):
   [docs/qnx/DEMO_SCRIPT.md](docs/qnx/DEMO_SCRIPT.md)
3. **Signed-in judge walkthrough** (baseline, PDF, verification counts):
   [docs/qnx/RELEASE.md](docs/qnx/RELEASE.md)
4. **Compiler evidence** (QNX SDP 8.0 `qcc` + `secpolcompile`, exit codes):
   [docs/qnx/VALIDATION.md](docs/qnx/VALIDATION.md) and
   [docs/qnx/EVIDENCE.md](docs/qnx/EVIDENCE.md)
5. **CLI reference** (commands, exit codes, offline guarantees):
   [docs/qnx/CLI.md](docs/qnx/CLI.md)

## What Guardian checks

Nine detector rules plus one source-policy correlation check:

- C/C++: `qnx-shell-exec`, `qnx-threadctl-io`, `qnx-threadctl-io-priv`,
  `qnx-interrupt-attach`, `qnx-ability-priv-grant`
- Policy (documented subset): unrestricted attaches, wildcard file types,
  unlocked abilities, unbounded ranges
- Correlation: `qnx-policy-io-broader-than-request`, via an explicit
  `guardian-qnx.json` project map that Guardian treats as a supplied
  deployment assumption, never an inference

Rule details live in [docs/qnx/README.md](docs/qnx/README.md). The CLI
v1.1.0 additionally ships general static rules for JavaScript/TypeScript,
Python, PHP, shell, Dockerfiles, GitHub Actions, Terraform, Kubernetes
manifests, and environment files (`guardian languages` lists the scope).

## Scope honesty

Guardian performs **host-side static analysis only**. QNX SDP 8.0
cross-compilation of the bundled fixtures is verified (see
[docs/qnx/VALIDATION.md](docs/qnx/VALIDATION.md)); booting or executing
anything on a QNX target is not verified, and Guardian never claims
runtime-tested or exploit-confirmed results. Findings are review flags.
A clean scan is not proof of security.

## Test fixtures and synthetic credentials

This repository intentionally contains vulnerable samples and fake
secrets used to exercise and verify the scanner:

- `action/guardian-*.c`, `action/*.secpol`, `action/qnx-correlation/`
- `server/scan-samples/` (vulnerable/corrected pairs, including
  `env/.env.vuln` with a synthetic sequential-pattern key)
- `server/bench/truth.json` (benchmark truth data) and scanner test suites

These values are synthetic, documented in place, and skipped by default
scans. Do not "fix" them, do not report them as leaked credentials, and do
not copy them into real configuration. Scanners — including Guardian
itself — are expected to flag them; that is the point.

## Local development (Guardian)

```bash
# Server
cd server
npm install
# minimal .env: MONGODB_URI, JWT_SECRET, CLIENT_ORIGIN=http://localhost:5173
npm run dev

# Client (new terminal)
cd client
npm install
# .env: VITE_API_URL=http://localhost:5000/api
npm run dev
```

The offline CLI needs no setup beyond Node.js 18.11+; see
[docs/qnx/CLI.md](docs/qnx/CLI.md). Judge sign-in uses a designated
non-admin account; the repository's generic Render blueprint enables
passwordless demo login, so confirm that route stays disabled in any
public Guardian environment.

## Legacy: original Firebase submission

The earlier Threat Modeler / Firebase AI submission is preserved
verbatim in [docs/firebase/README.md](docs/firebase/README.md). The
`action/` CI instructions there target the original Threat Modeler
backend and are marked legacy. All current QNX work lives on the
`review/qnx-security-audit` branch; `main` predates it.

## License

MIT — see [LICENSE](LICENSE).
