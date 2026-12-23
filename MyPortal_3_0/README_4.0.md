# MyPortal 4.0 setup
- Pages root: MyPortal_3_0; output: public; framework: None; build command blank.
- Keep the existing D1 binding named DB.
- Back up D1, then run once: npx wrangler d1 execute myportal-db --remote --file=migrations/0002_myportal_4.sql
- Add Pages secrets ADMIN_KEY (long unique admin passphrase) and SESSION_SECRET (random 64+ characters).
- Deploy branch myportal-4.0 as Preview first. Test registration/login, admin, site allowlist, browser iframe, and block/unblock before merging to main.
- Existing links table/records are not dropped or rewritten.
- Browser is allowlist-only iframe viewing, not an open proxy; it cannot fetch arbitrary URLs server-side or bypass site restrictions. Sites may block iframe embedding.
- Passwords use salted PBKDF2-HMAC-SHA-256. Session cookies are signed, HttpOnly, Secure, SameSite=Strict. Login attempts are rate limited.
- Cloudflare free-plan quotas and third-party iframe restrictions apply.