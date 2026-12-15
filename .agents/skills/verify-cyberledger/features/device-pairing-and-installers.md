# Browser device-code pairing and hosted installers

Hosted install scripts (`/install.sh` for Ubuntu/Debian and `/install.ps1` for Windows 10/11/Server 2019+) install the `cyberledger` CLI, SOAR agent, and Fluent Bit collectors with zero flags, and browser device-code pairing (`cyberledger auth` → `dashboard:/pair?code=XXXX-XXXX`) lets an organization owner or admin approve a host and mint a dedicated `<hostname>-agent` API key without pasting secrets into shell history.

## Sub-features

- `installer-linux-sh` serves `GET /install.sh` (`text/x-shellscript`) on `www` with quiet ANSI step progress, optional `--key`, `--skip-fluent-bit`, `--ref`, `--force-reinstall --no-deps`, UFW sudoers, and Fluent Bit systemd drop-in.
- `installer-windows-ps1` serves `GET /install.ps1` (`text/plain`) on `www` with `python -m pip`, SID-safe ACLs (`*S-1-5-18`, `*S-1-5-32-544`), `CyberLedgerAgent` Scheduled Task, `pfirewall.log` logging, and `CyberLedgerFluentBit` Windows service.
- `device-auth-api` exposes `POST /api/v1/device-auth/start` (`201`, 600s TTL in Redis or in-memory fallback), `POST /api/v1/device-auth/poll` (`200`, one-time `api_key` delivery), `GET /api/v1/device-auth/:userCode`, and owner/admin `POST /:userCode/approve` & `POST /:userCode/deny` (`409` on repeat decision).
- `device-auth-dashboard-ui` renders `/pair` (`DevicePairingView`) on `dashboard`, preserves `?code=...` in `sessionStorage` across unauthenticated redirects to `www:/login`, displays host details + target workspace, and confirms `Host paired` → `Return to console`.
- `device-auth-cli` runs `cyberledger auth` (`--api-url`, `--hostname`, `--env-file`, `--no-restart`, or `--key-stdin`), polls until approved, writes `agent.env` atomically (`0640` on Linux), and restarts the host service.

## How to get to it (user POV)

- Fetch `GET http://localhost:<wwwPort>/install.sh` or `GET http://localhost:<wwwPort>/install.ps1`.
- Run `cyberledger auth` on a Linux or Windows host to print the 8-character pairing code and `dashboard:/pair?code=XXXX-XXXX` URL.
- Open `http://localhost:<dashboardPort>/pair` (or `/pair?code=XXXX-XXXX`) in a browser while signed in as an organization owner or admin.

## Driving it with control-cyberledger

Preconditions:

- CyberLedger `api`, `www`, `dashboard`, and `browser` are healthy (`$H doctor` reports `"healthy": true`).
- `services/cyber/agent/.venv` is installed (`uv --directory services/cyber/agent sync --extra dev`).
- For approval steps, sign up a disposable user on `www:/signup` and create a workspace on `dashboard:/` first (see [Auth and account lifecycle](./auth-and-account.md) and [Dashboard security console](./dashboard-console.md)).

- **Verify hosted Linux and Windows installers.** Fetch both routes from `www`. Run `$H http GET /install.sh --service www --save pairing/install-sh.json` and `$H http GET /install.ps1 --service www --save pairing/install-ps1.json`. Both return HTTP `200`, and `/install.sh` passes `bash -n`.
- **Start device-code pairing from the CLI.** Run `services/cyber/agent/.venv/bin/cyberledger auth --api-url http://127.0.0.1:<apiPort> --hostname verify-pair-01 --env-file /tmp/verify-pair-${CYBERLEDGER_VERIFY_RUN_ID}.env --no-restart` in the background and read `Pairing code: <USER_CODE>` from stdout.
- **Approve the pairing code in the browser.** With an authenticated owner session on `dashboard`, open the pairing URL and approve. Run `$H browser goto "dashboard:/pair?code=$USER_CODE"`, `$H browser wait-text "verify-pair-01"`, `$H browser wait-text "$USER_CODE"`, `$H browser screenshot --path pairing/before-approve.png`, `$H browser click --role button --name "Approve & connect host"`, `$H browser wait-text "Host paired"`, `$H browser screenshot --path pairing/after-approve.png`, and `$H browser click --role button --name "Return to console"`. The browser returns to `Security overview`.
- **Verify one-time key delivery on disk.** Wait for the background `cyberledger auth` process to exit `0` and confirm `/tmp/verify-pair-${CYBERLEDGER_VERIFY_RUN_ID}.env` contains `CYBERLEDGER_API_KEY=cl_live_` and `CYBERLEDGER_HOSTNAME=verify-pair-01`. Remove the temporary env file afterward.
- **Verify unauthenticated `/device-auth/:userCode` guard.** Run `$H http GET /api/v1/device-auth/ABCD-EFGH --service api --save pairing/unauth-lookup.json`. Response status is `401`.

## Gotchas

- `POST /api/v1/device-auth/poll` deletes the pairing record immediately after returning an `approved` response so the raw `cl_live_` key can only be claimed once; a second poll returns `{"status":"expired"}`.
- Approving or denying an already-resolved code returns HTTP `409 Conflict`; non-admin org members receive HTTP `403`.
- In Vercel production, `src/apps/dashboard/vercel.json` must keep the SPA fallback rewrite (`/(.*) -> /index.html`) so direct visits to `https://app.cyberledger.dev/pair?code=...` do not 404.
- Clean up `/tmp/verify-pair-*.env` and delete the disposable test user on `www` before calling `$H cleanup`.
