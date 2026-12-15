# Dashboard security console

The CyberLedger security console gates access behind a live `www` session and workspace check, connects to `@cyberledger/api` over REST (`VITE_API_URL`) and Socket.io (`/dashboard`, including live `logs:ingested` streaming), and lets an authenticated operator onboard a security workspace, pair hosts at `/pair`, switch across Workspace (`Overview`, `Incidents`, `Live Feed`, `Mitigations`, `Servers`) and Administration (`API Keys`, `Allowlists`, `Settings`) views, filter logs and incidents, block or unblock IPs, persist Auto-Block settings, reset workspace telemetry, and open the `Connect a host` modal.

## Sub-features

- `dash-auth-gate` redirects unauthenticated visitors on `dashboard:/` to `www:/login`.
- `dash-workspace-onboarding` renders `Create your security workspace` when a signed-in user belongs to 0 organizations and creates an org via `POST ${WWW_URL}/api/me`.
- `dash-nav-views` switches across Workspace (`Overview`, `Incidents`, `Live Feed`, `Mitigations`, `Servers`) and Administration (`API Keys`, `Allowlists`, `Settings`) views.
- `dash-autoblock-persist` toggles the sidebar `Auto-Block` switch, persists the change via `PATCH /api/v1/settings`, and retains it across a full page reload.
- `dash-mitigations-ui` blocks and unblocks target IPs from the `Mitigations` view (`Firewall mitigations and delivery log`) and shows live delivery status.
- `dash-admin-panels` manages protected CIDR entries in `Allowlists`, ingestion keys in `API Keys`, and SIEM/SOAR policy plus two-step `Reset telemetry` (`POST /api/v1/settings/reset-telemetry`) in `Settings`.
- `dash-live-feed-stream` streams incoming `logs:ingested` Socket.io events directly into `Live Feed` (respecting `Pause`) with layer filters (`All layers`, `Firewall`, `Nginx`, `OS Auth`, `App`).
- `dash-add-server` opens `Connect a host` with a `Linux` / `Windows` OS tablist (`install.sh` + `sudo cyberledger auth` or `install.ps1` + `cyberledger auth`), optionally generates a headless `cl_live_` key inline, refreshes connected hosts (`Refreshed connected hosts`), and closes via `Close` or `Escape`.

## How to get to it (user POV)

- Open `http://localhost:<dashboardPort>/` directly in a browser.
- Sign in on `www:/login` or `www:/signup` to be redirected straight into the console (or workspace onboarding if the user has 0 organizations).
- Click `Open live dashboard` or `Inspect full console` on `www:/`.

## Driving it with control-cyberledger

Preconditions:

- CyberLedger `api`, `www`, `dashboard`, and `browser` are healthy (`$H doctor` reports `"healthy": true`), and `dashboard` was launched with `VITE_API_URL` pointing at the isolated `api` port.
- For authenticated steps, sign up or sign in a disposable user on `www` first (see [Auth and account lifecycle](./auth-and-account.md)), and delete that user after verification.

- **Verify unauthenticated redirect.** Visit `dashboard:/` in a clean unauthenticated browser. Run `$H browser goto dashboard:/` and `$H browser wait-url "/login"`. The browser redirects to `http://localhost:<wwwPort>/login` and displays `Sign in to cyberLedger`.
- **Create a security workspace.** After signing up a new user (0 orgs), create a workspace on the onboarding screen. Run `$H browser wait-text "Create your security workspace"`, `$H browser fill --role textbox --name "Workspace name" --value "Verify Ops ${CYBERLEDGER_VERIFY_RUN_ID}"`, `$H browser click --role button --name "Create workspace"`, `$H browser wait-text "Security overview"`, `$H browser snapshot --path dashboard/overview-initial.aria.txt`, and `$H browser screenshot --path dashboard/overview-initial.png`. The console loads with the signed-in email, `All servers (0)`, and `Realtime connected` in the header.
- **Toggle and persist Auto-Block.** Pause automated blocking and verify persistence across reload. Run `$H browser click --role switch --name "Toggle automatic blocking for risk 90 and above"`, `$H browser wait-text "Manual review only"`, `$H browser goto dashboard:/`, and `$H browser wait-text "Manual review only"`. The switch remains off (`aria-checked="false"`) after reload and `public.organization_settings.auto_block_enabled` is `false`.
- **Open Mitigations and block an IP.** Switch to `Mitigations` and submit a manual block. Run `$H browser click --role button --name "Mitigations"`, `$H browser wait-text "Firewall mitigations and delivery log"`, `$H browser fill --role textbox --name "Target IP (IPv4 or IPv6)" --value "203.0.113.45"`, `$H browser click --role button --name "Block IP"`, and `$H browser wait-text "Blocked 203.0.113.45"`. A mitigation row appears in the delivery log and in `public.mitigations`.
- **Inspect Administration views and Reset telemetry.** Navigate through the admin panels. Run `$H browser click --role button --name "Allowlists"` and `$H browser wait-text "Protected CIDR allowlists"`; `$H browser click --role button --name "API Keys"` and `$H browser wait-text "Ingestion & agent API keys"`; `$H browser click --role button --name "Settings"` and `$H browser wait-text "Organization SIEM & SOAR policy"`. To verify two-step telemetry reset (owner/admin only), run `$H browser click --role button --name "Reset telemetry"`, `$H browser wait-text "Confirm reset"`, `$H browser click --role button --name "Confirm reset"`, and `$H browser wait-text "Cleared"`.
- **Open Add server modal.** Launch the cross-platform host setup dialog, switch OS tabs, and refresh fleet status. Run `$H browser click --role button --name "Add server"`, `$H browser wait-text "Connect a host"`, `$H browser click --role tab --name "Windows"`, `$H browser wait-text "install.ps1"`, `$H browser click --role tab --name "Linux"`, `$H browser screenshot --path dashboard/add-server-modal.png`, `$H browser click --role button --name "Refresh fleet"`, and `$H browser wait-text "Refreshed connected hosts"`. Clicking `Refresh fleet` refreshes hosts and closes the modal (or dismiss without refreshing via `Close` / `Escape`).
- **Proof.** Capture the final authenticated console state. Run `$H browser snapshot --path dashboard/after-interactions.aria.txt` and `$H browser screenshot --path dashboard/after-interactions.png`. Artifacts show the live console state and signed-in operator identity.

## Gotchas

- A newly registered user has 0 organizations and lands on `Create your security workspace` instead of `Security overview`; create a workspace before driving console views.
- The search textbox accessible name is `Filter incidents and logs by IP, MITRE technique, or message`; `Filter by server` filters by host UUID (and starts at `All servers (0)` on a fresh workspace).
- The `Auto-Block` switch accessible name interpolates the active threshold (`Toggle automatic blocking for risk <threshold> and above`) and mutates `public.organization_settings` in Postgres.
- If `www` is stopped while `dashboard` is open, `dashboard` renders `Unable to verify your session` with `Retry` and `Sign in` actions rather than redirecting.
- Always clean up the disposable test account on `www` after finishing dashboard verification.
