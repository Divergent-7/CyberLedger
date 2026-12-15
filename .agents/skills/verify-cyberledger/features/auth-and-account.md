# Auth and account lifecycle

Auth and account lifecycle lets a user register with email and password on `www`, authenticate into the dashboard via a shared Neon Auth session cookie, sign out, sign back in, and permanently delete their account with confirmed removal from Postgres.

## Sub-features

- `auth-validation` rejects malformed email or short passwords with an accessible status message before calling Neon Auth.
- `auth-signup` creates a new user via `/signup`, sets the session cookie, and redirects to the dashboard.
- `auth-session-me` returns the signed-in user, Bearer JWT (`token`), organizations, and `activeOrganizationId` from `GET /api/me`, supports workspace creation via `POST /api/me`, and displays the `Account menu` on `/`.
- `auth-signout-and-signin` signs out from the account menu, clears the session, and signs back in via `/login`.
- `auth-delete-account` permanently deletes the user from `neon_auth."user"` via the two-step account deletion confirmation and clears all session cookies.

## How to get to it (user POV)

- Choose `Get started` or `Sign in` in the `www` navigation bar.
- Open `http://localhost:<wwwPort>/signup` or `http://localhost:<wwwPort>/login` directly.
- Switch between `Sign in` and `Create account` using the `Authentication mode` tablist.
- While signed in on `www:/`, choose the `Account menu for <name>` button to access `Sign out` and `Delete account`.

## Driving it with control-cyberledger

Preconditions:

- CyberLedger `www`, `dashboard`, and `browser` are healthy (`$H doctor` reports `"healthy": true`).
- Set `export VERIFY_EMAIL="verify-${CYBERLEDGER_VERIFY_RUN_ID}@example.test"` and `export VERIFY_PASS="VerifyPass123!"`.
- No existing row in `neon_auth."user"` has `email = $VERIFY_EMAIL`.

- **Check unauthenticated session.** Confirm `/api/me` rejects anonymous callers. Run `$H http GET /api/me --service www --save auth/me-unauth.json`. Response status is `401` with `{"error":"Unauthorized"}`.
- **Test client validation.** Open `/signup` and submit an invalid form. Run `$H browser goto www:/signup`, `$H browser wait-text "Create your cyberLedger account"`, and `$H browser click --role button --name "Create account"`. A `role="status"` banner reports `Enter your full name, a valid work email, and a password of at least 8 characters.`.
- **Register disposable user.** Fill the signup form and submit. Run `$H browser fill --role textbox --name "Full name" --value "Verify Operator"`, `$H browser fill --role textbox --name "Work email" --value "$VERIFY_EMAIL"`, `$H browser fill --role textbox --name "Password" --value "$VERIFY_PASS"`, `$H browser screenshot --path auth/signup-filled.png`, and `$H browser click --role button --name "Create account"`. The browser redirects to `http://localhost:<dashboardPort>/` and renders the workspace onboarding screen `Create your security workspace` (because a brand-new user has 0 organizations).
- **Verify DB side effect.** Confirm the user row exists in Postgres. Run `$H db-query 'SELECT id, email, name FROM neon_auth."user" WHERE email = $1' --params "[\"$VERIFY_EMAIL\"]" --save auth/db-user-created.json`. `rowCount` is `1` and `email` matches `$VERIFY_EMAIL`.
- **Verify landing account menu and sign out.** Return to `www:/`, open the account menu, and sign out. Run `$H browser goto www:/`, `$H browser wait-text "Deploy an agent"`, `$H browser click --role button --name "Account menu for Verify Operator"`, `$H browser snapshot --path auth/account-menu.aria.txt`, `$H browser click --role button --name "Sign out"`, and `$H browser wait-text "Start protecting"`. The navbar reverts to `Sign in` and `Get started`.
- **Sign back in via `/login`.** Authenticate with the created credentials. Run `$H browser goto www:/login`, `$H browser wait-text "Sign in to cyberLedger"`, `$H browser fill --role textbox --name "Email" --value "$VERIFY_EMAIL"`, `$H browser fill --role textbox --name "Password" --value "$VERIFY_PASS"`, `$H browser click --role button --name "Sign in"`, and `$H browser wait-text "Create your security workspace"`. The browser lands on the authenticated dashboard again (or `Security overview` if the user already created a workspace).
- **Delete disposable account (cleanup + proof).** Return to `www:/` and complete the two-step delete flow. Run `$H browser goto www:/`, `$H browser click --role button --name "Account menu for Verify Operator"`, `$H browser click --role button --name "Delete account"`, `$H browser wait-text "Delete your account?"`, `$H browser screenshot --path auth/confirm-delete.png`, `$H browser click --role button --name "Delete account"`, and `$H browser wait-text "Start protecting"`. The session clears and the user is returned to the signed-out landing page.
- **Confirm deletion in DB.** Run `$H db-query 'SELECT id, email FROM neon_auth."user" WHERE email = $1' --params "[\"$VERIFY_EMAIL\"]" --save auth/db-user-deleted.json`. `rowCount` is `0`.

## Gotchas

- `www` and `dashboard` MUST both use `localhost` (never `127.0.0.1` on one and `localhost` on the other) or cross-port session cookies will not be sent to `${WWW_URL}/api/me`.
- Visiting `/login` or `/signup` while already signed in immediately redirects to `www:/`.
- Google and GitHub OAuth buttons on `/login` and `/signup` currently display an informational notice rather than initiating OAuth.
- `Open live dashboard` is rendered on `www:/` both when signed out and when signed in; wait for `Deploy an agent` or `Account menu for <name>` to prove an authenticated landing state.
- When `Delete account` is clicked inside the account menu, the trigger button is replaced by the confirmation panel containing a confirming `Delete account` button. Always wait for `Delete your account?` before clicking the confirming `Delete account` button.
