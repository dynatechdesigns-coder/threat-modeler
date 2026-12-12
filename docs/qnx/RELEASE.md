# Dynatech Guardian release and submission notes

## Submission copy

**Dynatech Guardian** helps developers review privilege use in QNX Neutrino 8.0 projects. Its CLI and web scanner use the same static rules for C/C++ and `.secpol` files. Given an explicit project map, Guardian connects a `ThreadCtl` I/O request to the corresponding security policy grant and shows both source locations. Fix & Verify checks whether the relevant inputs were present in the rescan before reporting a finding as fixed.

**What to show.** Upload the bundled project, open the finding at `src/driver.c:4` and the related grant at `policy/driver.secpol:5`, then rescan the corrected project. The policy grant narrows from `io:0-1` to `io:0`. Guardian reports one fixed finding and keeps the existing I/O-request review flag open. The report can be exported as a PDF.

**SDK evidence.** On Windows, QNX SDP 8.0 `qcc` cross-compiled `action/guardian-test.c` for `gcc_ntox86_64`. The installed `secpolcompile` produced a binary policy for each cross-file fixture, with exit code `0` in all three cases. Target execution and policy enforcement remain untested. The check covers the documented legacy I/O request and supported explicit grants. [SDK validation](VALIDATION.md)

## Signed-in judge walkthrough

1. From the repository root, create the two ZIPs with the same relative paths inside each archive. Run these commands in PowerShell.

   ```powershell
   Compress-Archive -Path .\action\qnx-correlation\before\* -DestinationPath .\guardian-before.zip
   Compress-Archive -Path .\action\qnx-correlation\after\* -DestinationPath .\guardian-after.zip
   ```

2. Sign in to the Guardian demo environment with the designated non-admin account. Open **Code Vault**, choose **Quick Scan**, and upload `guardian-before.zip`.
3. Open the cross-file finding in **Threat Report**. Point out the policy type `sensor_t`, the location in each file, and how `guardian-qnx.json` supplies the relationship. Download the PDF if the judges want a report.
4. Select **Verify Fix** and upload `guardian-after.zip` with **Quick Scan**. Compare shows **1 fixed, 1 still open, 0 new, and 0 not verifiable**. The open finding is the original I/O-request review flag.
5. Show the Windows compiler results. If the hosted demo is unavailable, use the local CLI walkthrough. [CLI demo](DEMO_SCRIPT.md#optional-cross-file-io-policy-demo)

## Controlled deployment

| Check | Acceptance condition |
|---|---|
| Release target | A confirmed Guardian frontend and API pair separate from the original Threat Modeler. Record the release commit and the previous Guardian revision for rollback. |
| Frontend and API | The frontend build's `VITE_API_URL` ends in `/api` and points to the matching Guardian API. The API allows the exact frontend origin. The deployed frontend's Content Security Policy permits connections to the API origin. |
| Demo access | Use the designated account with ordinary sign-in. The repository's generic Render blueprint enables passwordless demo sign-in, so confirm that route is disabled in any public Guardian environment used for this walkthrough. |
| Storage and cleanup | Confirm the Guardian environment's storage isolation and upload deletion using only a disposable fixture. Check that a verification Retry asks for a fresh upload after deletion and retains the baseline. |
| Release smoke test | On the confirmed Guardian pair, repeat the signed-in baseline scan, PDF download, and verification. Verify that an unauthenticated request for scan reports is rejected. |
| Submission | Add the confirmed Guardian demo URL, the release revision, and the walkthrough recording when available. Keep demo credentials outside the submission. |

The designated pair is [Guardian](https://dynatechguardian.vercel.app) and the
[Guardian API](https://dynatech-qnx-api.duckdns.org/api/health). Read-only
checks passed for HTTPS, health, unauthenticated access controls and CORS.
The Vercel `dynatechguardian` deployment for frontend revision `d085461`
reported success; the signed-in browser walkthrough on the final pair and
the demo recording are still pending. The
[hosted preflight and release plan](HOSTED_PREFLIGHT.md) records the
remaining approval and validation steps.

## Rehearsal results for `28e1867`

- **Integration:** 224 targeted tests passed and the frontend production build succeeded. All three cross-file policy fixtures compiled on the Windows QNX host.
- **Local signed-in rehearsal:** The production frontend ran in Edge against the real Express login, upload, and scan routes. The server used a disposable account, in-memory report persistence, and local upload storage. An unauthenticated scan-list request returned HTTP `401`.
- **Observed flow:** Threat Report and the downloaded PDF showed both evidence locations. The corrected archive gave one fixed finding and one still open. A documentation-only verification stayed failed, and **Upload again** retained the original baseline. The local runner deleted all three raw uploads.
- **Pending:** Repeat the browser walkthrough once the designated Guardian pair serves the approved release. Record the deployed revision and demo recording before submission. The local rehearsal did not exercise hosted persistence, cloud upload storage, or external sign-in providers.
