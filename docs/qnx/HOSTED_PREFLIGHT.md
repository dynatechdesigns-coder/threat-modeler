# Guardian hosted release preflight

Candidate `28e1867` on `review/qnx-security-audit`. Read-only probes ran on
December 11, 2026. The hosted release has not been approved for deployment.

## 2026-12-12 update (no approval implied)

- Pushed HEAD is now `d085461` (landing-page v1.1.0 update, single file).
  The Vercel `dynatechguardian` frontend deployment for that commit
  reported success; the `server` project's deployment failure for the same
  commit also occurs on earlier commits and is unrelated to this change.
- The Dec-11 "served release" row below describes that day's state; the
  hosted signed-in walkthrough, demo recording, and any release approval
  are still pending. The `$release` pin in the procedure below stays at
  `28e1867` until approval consciously moves it to the reviewed revision.

## Observed on the hosted pair

| Check | Result |
|---|---|
| DNS and HTTPS | Both hostnames resolved and responded over validated HTTPS. The frontend returned `200` through Vercel. The API responded through Nginx on Ubuntu. |
| Frontend routing | `/login` and `/vault` returned the application shell. The frontend asset embeds `https://dynatech-qnx-api.duckdns.org/api`. The response CSP permits that API origin under `connect-src`. |
| Health | `GET /api/health` returned `200` and `status: ok`. The route returns status and time without querying the database. |
| Authentication | Anonymous requests to `/api/auth/me` and `/api/scans` returned `401`. `/api/auth/me` also returned `401` for a deliberately invalid bearer token. Signed-in session renewal, logout and the current passwordless judge-login setting were not checked. |
| Upload and scan trigger | Both `OPTIONS` preflights returned `204` with the exact Guardian frontend in `Access-Control-Allow-Origin` and permission for `Authorization` and `Content-Type`. No upload or scan was created. |
| Served release | The current `ActiveScan` asset still contains `Start Hybrid AI Scan`. The current `Compare` asset contains `Better. The risk went down.` and lacks the `Not verifiable` state. The report asset lacks `QNX policy evidence`. The live frontend therefore does not contain the approved release UI. The exact frontend and API revisions remain unconfirmed. |
| Candidate build | A fresh local production build with the hosted `VITE_API_URL` passed. The output contains the Guardian API URL and the expected `QNX policy evidence`, `Not verifiable`, and `Upload again` markers. |
| Production database and signed-in workflow | Unverified. The signed-in browser, scanner, PDF and cleanup checks previously passed locally with in-memory report persistence and local uploads. A hosted test needs a designated non-admin account and approval to create disposable scans and reports. |

Hosts checked: [Guardian frontend](https://dynatechguardian.vercel.app) and
[Guardian API health](https://dynatech-qnx-api.duckdns.org/api/health).

## Release target and approval gates

- GitHub reports `main` as the repository default and Vercel build statuses for
  multiple projects on the same repository, including the original Threat
  Modeler. The `dynatechguardian` project reported successful builds for both
  `feature/qnx-guardian` and `review/qnx-security-audit`. Those checks establish
  that the integration builds the branches. They do not identify which branch
  owns the public Guardian alias. GitHub returned no deployment records in the
  deployment lookup.
- In the Guardian Vercel project, confirm that the Domains page lists
  `dynatechguardian.vercel.app`. Record its Git production branch, active
  deployment ID and source commit, Root Directory, and Node version. Check what
  a push to the review branch would trigger for the other connected projects
  before publishing the candidate. [Vercel Git deployment behavior](https://vercel.com/docs/git/vercel-for-github)
- Confirm the Oracle Guardian host, checkout or artifact directory, process
  manager, service name, and current revision with the operator. The public
  Nginx response does not identify the process manager or release procedure.
  `render.yaml` is the generic Threat Modeler blueprint and enables passwordless
  demo login. It is not the Oracle release definition.
- Approve the branch promotion, any needed dashboard or Oracle configuration
  changes, and the hosted smoke test separately. Use secure access to a
  designated non-admin account. Keep credentials out of Git and chat.

## Deployment steps after approval

### 1. Publish the reviewed revision

Leave the local submission draft and `server/scripts/r2-smoke.mjs` unstaged.
Use the pinned commit rather than publishing workspace files. These PowerShell
commands are for the approved release window only.

```powershell
$release = '28e1867d345b7c6c3855b7fd06d3ff1a75f53150'
git fetch origin refs/heads/review/qnx-security-audit:refs/remotes/origin/review/qnx-security-audit
if ($LASTEXITCODE -ne 0) { throw 'Could not verify the remote review branch.' }
git show --no-patch --format='%H %s' $release
git merge-base --is-ancestor origin/review/qnx-security-audit $release
if ($LASTEXITCODE -ne 0) { throw 'The review branch advanced. Review the new commits before publishing.' }
git log --oneline "origin/review/qnx-security-audit..$release"
git diff --name-status "origin/review/qnx-security-audit..$release"
git push origin "${release}:refs/heads/review/qnx-security-audit"
```

The last command may trigger Vercel builds. If the confirmed Guardian
production branch is `review/qnx-security-audit`, that push may publish the
production frontend. Hold it until the backend and rollback are ready. If
the production branch is a separate Guardian branch, open a PR from the
review branch to that confirmed branch and inspect the full production diff
before merging. Never use `main` or a force push for this release. If the
branches have diverged, review the additional commits before choosing a
promotion method. Record the resulting release SHA and use it for both tiers.

### 2. Stage the Guardian Oracle API revision

Use a new release directory and the operator's existing deployment method.
Retain the previous release and its dependency tree. Build from the same
reviewed commit that will back the frontend. Run these from the candidate
checkout before switching the service:

```sh
git checkout --detach "$GUARDIAN_RELEASE_SHA"
git rev-parse HEAD
node --version
npm ci --prefix server --omit=dev
```

The lockfile's Mongoose 9.12.2 requires Node `>=20.19.0`; use a supported
installed runtime meeting that requirement. Preserve the Guardian's existing
database URI, JWT secret, and storage credentials. Confirm `NODE_ENV=production`,
`CLIENT_ORIGIN=https://dynatechguardian.vercel.app`, `SCANNER_PROVIDER=agent`,
`DELETE_UPLOADS_AFTER_SCAN=true`, and `DEMO_LOGIN_ENABLED=false` for the signed-in
walkthrough. Preserve the existing Guardian storage namespace and R2
jurisdiction. Preserve the configured loopback binding and port if Nginx is the
reverse proxy, and confirm the upstream and upload size limit. Leave optional
AI and billing settings as configured. Run the fixture walkthrough in Quick
Scan mode.

If the confirmed service uses systemd, the operator can record its current
working directory and unit file without printing its environment:

```sh
sudo systemctl show "$GUARDIAN_UNIT" -p WorkingDirectory -p FragmentPath -p MainPID
# After the existing release mechanism points this unit at the approved revision:
sudo systemctl restart "$GUARDIAN_UNIT"
sudo systemctl is-active "$GUARDIAN_UNIT"
curl --fail --silent --show-error https://dynatech-qnx-api.duckdns.org/api/health
```

Use the verified equivalent if the service runs under another manager. Drain
or allow active Guardian scans to finish first. Server startup marks reports
left in `running` as failed. The report changes add optional fields including
`ruleCoverage`, `qnxCoverage` and finding `qnxEvidence`. No application
migration or backfill is required by this diff. Existing reports remain
readable. A historical rescan without coverage cannot confirm absent findings.

### 3. Promote the Guardian frontend and validate

Confirm the active Vercel Root Directory and build settings. With `client`
as the root, use the Vite build and `dist`; with repository root, the checked-in
root configuration builds with `npm run build --prefix client` and outputs
`client/dist`. The repo's stricter CSP lives in `client/vercel.json`; if root
configuration is active, verify the deployed CSP still permits the Guardian
API and retains the intended policy. Set the Guardian project's Production
`VITE_API_URL` to `https://dynatech-qnx-api.duckdns.org/api` before building.
Vite embeds this value in the client build. Check HTTPS, the API origin and
the new report and Retry markers after promotion.

With the designated account, sign in and reload. A successful `/api/auth/me`
and report-list response provide an application-level database check. Start
the signed-in ZIP walkthrough from [RELEASE.md](RELEASE.md), retrieve the
completed report, confirm both evidence locations in the PDF, and expect
**1 fixed, 1 still open, 0 new, 0 not verifiable**. Use a third disposable
documentation-only upload to test the failed-scan Retry path. Confirm the
baseline is retained in **Upload again**, `filesDeleted` is recorded, and the
storage operator verifies removal of those fixture objects. Sign out and
confirm the protected view requires sign-in again. Leave other reports and
objects untouched.

## Rollback and user impact

Record the current Vercel production deployment ID and Oracle revision or
artifact before switching either tier. Roll back to that compatible pair if
sign-in, report retrieval, cleanup or comparison fail. Use the Guardian
project's Instant Rollback for the frontend and the Oracle service's existing
release switch followed by a restart for the backend. Recheck health, CORS,
sign-in and the report list. A Vercel rollback restores a prior build with its
bundled configuration. [Vercel rollback behavior](https://vercel.com/docs/instant-rollback)

Keep the database and stored reports in place during a code rollback. The
new optional fields do not require reverting documents. An older frontend may
show the old comparison behavior, so suspend the verification demo until a
compatible pair is restored. The API restart can briefly interrupt service
and mark in-progress scans failed. Users may need to reupload a fixture if its
previous upload was cleaned up. Older published PDFs remain snapshots of the
reports they exported.
