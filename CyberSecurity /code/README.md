# Security Lessons: the research notes as working code

Every file here turns a lesson from `../research_notes/` into JavaScript you can run.
No installs needed: it only uses Node.js's built-in modules (Node 24.7+ for Argon2).

```bash
npm test          # 21 tests: each one proves a lesson works
npm start         # demo site → http://localhost:3000
```

| Research note | Code | What it does | Real-world lesson |
|---|---|---|---|
| account_protection.md | `lib/passwords.js` | Argon2id hashing (OWASP settings), NIST 2025 password rules, Have I Been Pwned check | LinkedIn 2012: unsalted SHA-1, ~117M cracked |
| account_protection.md | `lib/totp.js` | Authenticator-app 2FA (RFC 6238) + one-time backup codes | Twitter: only 2.3% used 2FA when optional |
| account_protection.md | `lib/sessions.js` | Hashed session tokens, new-device alerts, "log out everywhere" | Facebook 2018: ~30M tokens stolen |
| bug_bounty_abuse_defense.md | `lib/rateLimiter.js` | Per-IP + per-account limits, HTTP 429, lockout at 100 fails, spike alerts | Snapchat 2014: no rate limit, 4.6M leaked |
| bug_bounty_abuse_defense.md | `lib/disclosure.js` | security.txt builder/checker, Turnstile verify, honeypot | X's security.txt expired in 2024 |
| breaches_lessons.md | `lib/safeLogger.js` | Logger that redacts passwords, tokens, keys, card numbers | Twitter 2018, Facebook 2019 (€91M) |
| breaches_lessons.md | `lib/adminAccess.js` | Least-privilege roles, MFA + reason for risky actions, tamper-evident audit log, incident plan | Twitter 2020 admin-tool hijack |
| web_app_security.md | `lib/webSecurity.js` | Strict nonce CSP, HSTS, anti-clickjacking, safe cookies, CSRF tokens, auto-escaping `html` | Google 2016: 94.72% of CSPs bypassable |
| encryption_privacy.md | `lib/dataProtection.js` | AES-256-GCM field encryption (key in env), data minimisation, retention, masking | X Chat keys behind a 4-digit PIN; Discord 2025 ID leak |
| all of them | `lib/authService.js` | Sign-up / login / reset with no account enumeration, equal timing, 2FA, throttling | Twitter 2022 (5.4M), Facebook 533M |
| all of them | `server.js` | Demo website wiring everything together | |

**Before using this on a real site:** the demo keeps users in memory (they vanish on restart).
Swap in a real database, run it behind HTTPS, set `NODE_ENV=production` (turns on
Secure cookies + HSTS), and set `CSRF_SECRET` / `DATA_ENCRYPTION_KEY` in your `.env`.
For passkeys (the only login that stops live phishing), add a maintained WebAuthn library
such as `@simplewebauthn/server`.
