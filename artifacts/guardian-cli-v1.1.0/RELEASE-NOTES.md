# DynaTech Guardian CLI v1.1.0

Guardian v1.1.0 expands offline static review beyond QNX while retaining QNX source scanning, security-policy auditing, evidence-backed source and policy correlation, and coverage-aware baseline verification.

## Changes since v1.0.0

- Review JavaScript and TypeScript, Python, PHP, shell scripts, Dockerfiles, GitHub Actions, Terraform, Kubernetes manifests, and environment files with dedicated static rules. Run `guardian languages` for the supported checks and scope.
- Use the offline interactive workspace or `guardian chat` to scan, filter findings, inspect evidence, and export a report. Chat interprets a fixed set of commands. It has no shell or compilation action.
- Read severity-grouped findings and separate verification totals for fixed, remaining, new, and not-verifiable findings. Terminal output supports automatic or forced color, `NO_COLOR`, an ASCII fallback, and narrow consoles. JSON output carries no terminal formatting.
- Scan an individual GitHub Actions workflow with the same workflow rules used for a directory scan. The CLI preserves the workflow’s project-relative path.
- Correct hardcoded-credential false positives for labels concatenated with runtime-generated values and JSX conditionals such as password autocomplete. Recognized literal credentials remain redacted in evidence.
- Protect existing reports and baselines from accidental overwrites, bound file traversal and reads, and separate excluded entries from files skipped during analysis.
- Read v1.0 baselines that contain coverage metadata. A finding from an older report without coverage can still match a current finding. Confirming a fix requires comparable coverage.

## Install from the release assets

Verify `dynatech-guardian-cli-1.1.0.tgz` against `SHA256SUMS.txt` before installing. The standalone package requires Node.js 18.11 or later and declares zero external npm dependencies.

```sh
npm install -g --offline ./dynatech-guardian-cli-1.1.0.tgz
guardian --version
```

On Windows, use `guardian.cmd` if PowerShell blocks the npm script shim.

Guardian performs static review. It runs locally without uploads, telemetry, AI services, or production credentials. The optional QNX SDP command locates installed compiler tools and runs `qcc` only when compilation is requested. Built binaries are not executed. The CLI does not automate policy compilation or verify target runtime security.
