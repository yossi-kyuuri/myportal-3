# MyPortal 4.0 — Preview and setup

## Current deployment layout
- Cloudflare Pages project root: `MyPortal_3_0`
- Framework preset: None
- Build output directory: `public`
- Build command: blank (or `exit 0` if Pages requires a command)
- Pages Functions are in `functions/`.
- Keep the existing D1 binding name `DB`.

## Important: use an isolated Preview database first
Do not run the migration against the live production D1 database as the first test.
1. Create a separate D1 database for Preview testing in Cloudflare.
2. In Pages > Settings > Functions > D1 database bindings, configure binding `DB` for the Preview environment to use that test database. Keep the Production binding pointed at the existing database.
3. Apply `migrations/0002_myportal_4.sql` to the Preview database only:
   `npx wrangler d1 execute <PREVIEW_DATABASE_NAME> --remote --file=migrations/0002_myportal_4.sql`
4. The migration creates the new account, allowlist, settings and rate-limit tables. It preserves the existing `links` table and rows, and seeds allowed hostnames from existing HTTPS links. Run it once per database.

## Preview secrets
In Cloudflare Pages > Settings > Variables and Secrets, add these as **Secrets** for the Preview environment:
- `ADMIN_KEY`: a long, unique administrator passphrase. Do not reuse an account password.
- `SESSION_SECRET`: a cryptographically random secret of at least 64 characters.

Keep the Preview and Production secrets separate. Do not paste secrets into GitHub, source files, or chat. Production secrets and the production D1 binding should only be configured after Preview testing is complete and you intentionally approve a production rollout. Changes to Pages variables/secrets take effect on the next deployment.

## Preview deployment
- Open the GitHub pull request for branch `myportal-4.0`.
- Cloudflare Pages Git integration should create a Preview deployment if Preview branch deployments are enabled.
- In Cloudflare Dashboard > Workers & Pages > your Pages project > Deployments, open the deployment for `myportal-4.0` and use its Preview URL.
- Keep the production branch set to `main`. Do not merge until the Preview is tested.

## Preview test checklist
- Register a test account and log in/out.
- Confirm existing seeded sites appear.
- Confirm an unapproved hostname is rejected and an approved hostname is accepted.
- Test opening a site, tab switching, closing tabs, back/forward and reload.
- Test site registration/deletion and iframe preview enable/disable in the admin page.
- Test user block/unblock and confirm blocked users cannot use the API.
- Confirm admin access fails with an incorrect key.
- Confirm sites that prohibit iframe embedding show a browser limitation and can be opened externally if desired.

## Security and feature limits
- This is an allowlist-based iframe browser, not an unrestricted proxy. It does not fetch arbitrary URLs through the server or bypass third-party restrictions.
- The allowlist validates the starting hostname. A permitted site may redirect its own iframe to another site; iframe-only browsing cannot fully enforce redirect destinations.
- Some sites prohibit iframe embedding with CSP or X-Frame-Options. Those pages cannot be forced to render inside MyPortal.
- Passwords use salted PBKDF2-HMAC-SHA-256. Session cookies are signed, HttpOnly, Secure and SameSite=Strict. Login attempts are rate-limited.
- Cloudflare free-plan quotas and third-party site behavior apply.
