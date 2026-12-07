# Landing page and threat workbench

The public landing page introduces CyberLedger and lets any visitor inspect a live multi-stage attack simulation on `web-prod-02`, pause or replay the event stream, inspect correlated MITRE ATT&CK stages, manually block or lift the simulated firewall rule, and copy the server install command.

## Sub-features

- `landing-render` loads the public home page with primary navigation, hero actions, and the threat workbench without requiring sign-in.
- `workbench-stream-pause` pauses and resumes the live simulated host event stream.
- `workbench-stage-inspect` selects any of the four correlated attack trace stages to update risk score, status, narrative, and MITRE chips.
- `workbench-manual-block` toggles the simulated firewall drop rule on `185.220.101.42` and appends a manual audit row to the event stream.
- `workbench-replay` resets the simulation back to its initial sequence.
- `landing-copy-install` copies the Linux (`install.sh`) or Windows (`install.ps1`) agent install command from the deploy section.

## How to get to it (user POV)

- Open `http://localhost:<wwwPort>/` in a browser.
- Scroll to or click the `Product` link in the primary navigation bar to reach `#product`.
- Click `Deploy` in the primary navigation bar to reach `#start` and copy the install command.

## Driving it with control-cyberledger

Preconditions:

- CyberLedger `www` and `browser` are healthy (`$H doctor` reports `"healthy": true`).
- Browser starts unauthenticated (fresh profile from `$H launch`).

- **Open landing page.** Navigate to the public root. Run `$H browser goto www:/` and `$H browser wait-text "Stop attacks"`. The hero heading `Stop attacks before they escalate.` and the `Sign in` / `Get started` navbar links are visible.
- **Inspect workbench region.** Wait for the interactive workbench to hydrate. Run `$H browser wait-text "Incident INC-4092"`. The region named `Interactive threat containment workbench` shows `web-prod-02`, live events, and the `Pause stream` button.
- **Pause stream.** Freeze the ticking stream so assertions stay deterministic. Run `$H browser click --role button --name "Pause stream"` and `$H browser wait-text "Stream paused for inspection"`. The button label switches to `Resume stream` with `aria-pressed="true"`.
- **Inspect stage 3 (SQL injection).** Select stage 03 in the correlated attack trace. Run `$H browser click --role button --name "SQL injection payload on POST /login"` and `$H browser wait-text "Critical"`. The incident panel displays `Risk 94`, `Critical`, and the `T1190 Exploit Public-Facing App` chip.
- **Capture action proof.** Save the inspected pre-block state. Run `$H browser snapshot --path landing-workbench/stage3-before-block.aria.txt` and `$H browser screenshot --path landing-workbench/stage3-before-block.png`. Both artifacts show `Incident INC-4092`, `Risk 94`, and the `Block 185.220.101.42` button.
- **Apply manual block.** Trigger containment from the workbench footer. Run `$H browser click --role button --name "Block 185.220.101.42"` and `$H browser wait-text "manual firewall drop applied"`. Status changes to `Blocked`, the rule shows `nft add element inet cyberledger blocked { 185.220.101.42 timeout 4h }`, and the button switches to `Lift block`.
- **Lift manual block.** Reverse containment. Run `$H browser click --role button --name "Lift block"` and `$H browser wait-text "Rule lifted"`. Status changes to `Rule lifted` and the stream logs `firewall rule lifted manually`.
- **Replay sequence.** Reset the workbench. Run `$H browser click --role button --name "Replay sequence"` and `$H browser wait-text "Streaming auth, nginx, and firewall logs"`. The stream resets and resumes.
- **Copy install command.** Navigate to the deploy CTA and copy the Linux or Windows install command. Run `$H browser click --role link --name "Deploy"`, `$H browser click --role button --name "Copy install command" --index 0`, and `$H browser wait-text "Copied"`. The button text transitions from `Copy` to `Copied` (two `Copy install command` buttons exist: index `0` for Linux `install.sh`, index `1` for Windows `install.ps1`).
- **Proof.** Capture the final workbench state after replay. Run `$H browser snapshot --path landing-workbench/after-replay.aria.txt` and `$H browser screenshot --path landing-workbench/after-replay.png`. Both artifacts confirm CyberLedger identity and reset stream state.

## Gotchas

- The workbench ticks every `1350 ms` unless paused or `prefers-reduced-motion` is set. Always click `Pause stream` before capturing stage-specific screenshots so the active stage does not advance mid-assertion.
- Clicking `Open live dashboard` or `Inspect full console` while signed out navigates to `dashboard`, which immediately redirects back to `www:/login`.
- Clicking `Copy install command` (visible text `Copy`) in headless Chromium may fall back to `document.execCommand("copy")` if clipboard permissions are denied; verify the button text transitions to `Copied`.
- In `next dev`, clicking `Pause stream` before client hydration completes will have no effect; wait for `Incident INC-4092` (or re-click once hydrated) before asserting `Stream paused for inspection`.
