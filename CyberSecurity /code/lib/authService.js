/**
 * authService.js: all the account lessons working together
 * (research notes: account_protection.md, breaches_lessons.md, bug_bounty_abuse_defense.md)
 *
 *  ✔ Same answer whether or not an account exists (Twitter 2022: 5.4M accounts;
 *    Facebook 533M scrape; Instagram 2026 reset-email wave)
 *  ✔ Same TIMING too: unknown emails still do a full password hash
 *  ✔ Login throttled per IP and per account, HTTP 429 (Snapchat 2014, NIST)
 *  ✔ Argon2id hashes + NIST password rules (LinkedIn 2012)
 *  ✔ Events logged, secrets never (Twitter 2018, Facebook 2019 €91M)
 *  ✔ TOTP two-step login + backup codes; new-device alerts; log out everywhere
 *  ✔ Recovery is as hard as login: reset links are single-use, short-lived,
 *    stored hashed, and resetting logs out every device
 */
import crypto from 'node:crypto';
import { hashPassword, verifyPassword, needsRehash, checkPasswordPolicy } from './passwords.js';
import { verifyTotp, generateSecret, generateBackupCodes, useBackupCode, otpauthUri } from './totp.js';
import { SessionStore } from './sessions.js';
import { LoginThrottle, RateLimiter, SpikeMonitor } from './rateLimiter.js';
import { createLogger } from './safeLogger.js';

export const MESSAGES = {
  badLogin: 'Email or password is incorrect.',
  signup: 'Check your email to finish creating your account.',
  reset: 'If that email has an account, we sent a reset link.',
  tooMany: 'Too many attempts. Please wait and try again.',
  needMfa: 'Enter the 6-digit code from your authenticator app.',
};

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const normEmail = (e) => String(e || '').trim().toLowerCase();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class AuthService {
  constructor({
    sessions = new SessionStore(),
    throttle = new LoginThrottle(),
    resetLimiter = new RateLimiter({ limit: 3, windowMs: 60 * 60e3 }),
    logger = createLogger({ service: 'auth' }),
    notify = async () => {},         // (to, subject, text) => send an email
    onSpike = () => {},
    siteName = 'My Site',
    applyDelays = true,              // tests can turn the growing delay off
  } = {}) {
    this.users = new Map();          // email -> user record
    this.resetTokens = new Map();    // sha256(token) -> { email, expires }
    this.sessions = sessions;
    this.throttle = throttle;
    this.resetLimiter = resetLimiter;
    this.log = logger;
    this.notify = notify;
    this.siteName = siteName;
    this.applyDelays = applyDelays;
    this.failMonitor = new SpikeMonitor({ threshold: 50, windowMs: 60e3, onSpike });
    this.dummyHash = null;           // used to equalise timing for unknown emails
  }

  async #dummy() {
    if (!this.dummyHash) this.dummyHash = await hashPassword(crypto.randomBytes(16).toString('hex'));
    return this.dummyHash;
  }

  /* ---------------- Sign up ---------------- */
  async signup({ email, password }) {
    email = normEmail(email);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
      return { ok: false, status: 400, message: 'Please enter a valid email address.' };
    }
    const policy = checkPasswordPolicy(password, { context: [email.split('@')[0], this.siteName] });
    if (!policy.ok) return { ok: false, status: 400, message: 'Please choose a stronger password.', problems: policy.problems };

    if (this.users.has(email)) {
      // Don't reveal it. Tell the real owner instead.
      await this.notify(email, `Sign-up attempt on ${this.siteName}`, 'Someone tried to create an account with your email. If it was you, just log in or reset your password.');
      this.log.security('signup_existing_email', { email });
      await this.#dummy();
      return { ok: true, status: 200, message: MESSAGES.signup };
    }
    this.users.set(email, {
      email,
      passwordHash: await hashPassword(password),
      totpSecret: null,
      totpLastStep: -1,
      backupHashes: [],
      createdAt: Date.now(),
    });
    this.log.info('signup', { email });
    return { ok: true, status: 200, message: MESSAGES.signup };
  }

  /* ---------------- Log in ---------------- */
  async login({ email, password, code, ip = 'unknown', userAgent = 'unknown' }) {
    email = normEmail(email);
    const gate = this.throttle.check(ip, email);
    if (!gate.allowed) {
      this.log.security('login_throttled', { email, ip, reason: gate.reason });
      return { ok: false, status: 429, message: MESSAGES.tooMany, retryAfterSec: gate.retryAfterSec };
    }
    if (this.applyDelays && gate.delayMs) await sleep(gate.delayMs);

    const user = this.users.get(email);
    // Always run a full hash check, even for unknown emails, so timing reveals nothing.
    const valid = await verifyPassword(String(password ?? ''), user ? user.passwordHash : await this.#dummy());

    if (!user || !valid) {
      this.throttle.recordFailure(email);
      this.failMonitor.record('login_failed');
      this.log.security('login_failed', { email, ip }); // the password is NOT logged
      return { ok: false, status: 401, message: MESSAGES.badLogin };
    }

    if (user.totpSecret) {
      if (!code) return { ok: false, status: 401, needMfa: true, message: MESSAGES.needMfa };
      const t = verifyTotp(user.totpSecret, code, { lastUsedStep: user.totpLastStep });
      if (t.ok) {
        user.totpLastStep = t.step;
      } else {
        const left = useBackupCode(String(code), user.backupHashes);
        if (!left) {
          this.throttle.recordFailure(email);
          this.log.security('mfa_failed', { email, ip });
          return { ok: false, status: 401, needMfa: true, message: 'That code didn\'t work. Try again.' };
        }
        user.backupHashes = left;
        this.log.security('backup_code_used', { email, remaining: left.length });
      }
    }

    this.throttle.recordSuccess(email);
    if (needsRehash(user.passwordHash)) user.passwordHash = await hashPassword(password); // upgrade old hashes
    const token = this.sessions.create(email, { ip, userAgent });
    this.log.info('login_ok', { email, ip });
    return { ok: true, status: 200, token, mfaEnabled: !!user.totpSecret };
  }

  logout(token) {
    const s = this.sessions.get(token);
    if (s) this.sessions.revoke(s.userId, s.id);
  }

  /* ---------------- Two-step login ---------------- */
  startTotpSetup(email) {
    const secret = generateSecret();
    return { secret, uri: otpauthUri(secret, normEmail(email), this.siteName) };
  }

  /** User proves the app works by typing a code; only then is 2FA switched on. */
  confirmTotpSetup(email, secret, code) {
    const user = this.users.get(normEmail(email));
    if (!user) return { ok: false };
    const t = verifyTotp(secret, code);
    if (!t.ok) return { ok: false, message: 'Code didn\'t match. Check your phone\'s clock.' };
    const { codes, hashes } = generateBackupCodes();
    Object.assign(user, { totpSecret: secret, totpLastStep: t.step, backupHashes: hashes });
    this.log.security('mfa_enabled', { email: user.email });
    return { ok: true, backupCodes: codes }; // show ONCE
  }

  /* ---------------- Password reset ---------------- */
  async requestPasswordReset(email, { ip = 'unknown' } = {}) {
    email = normEmail(email);
    const a = this.resetLimiter.hit(`ip:${ip}`);
    const b = this.resetLimiter.hit(`email:${email}`);
    // Even when limited we answer the same way, so it can't be used to probe accounts.
    if (a.allowed && b.allowed && this.users.has(email)) {
      const token = crypto.randomBytes(32).toString('base64url');
      this.resetTokens.set(sha256(token), { email, expires: Date.now() + 30 * 60e3 });
      await this.notify(email, `Reset your ${this.siteName} password`, `Use this link within 30 minutes: /reset?token=${token}`);
      this.log.security('reset_requested', { email, ip });
    } else if (!a.allowed || !b.allowed) {
      this.log.security('reset_throttled', { email, ip });
    }
    return { ok: true, status: 200, message: MESSAGES.reset };
  }

  async resetPassword(token, newPassword) {
    const key = sha256(String(token || ''));
    const entry = this.resetTokens.get(key);
    this.resetTokens.delete(key); // single use, even if it fails below
    if (!entry || entry.expires < Date.now()) return { ok: false, status: 400, message: 'This reset link is invalid or has expired.' };
    const user = this.users.get(entry.email);
    const policy = checkPasswordPolicy(newPassword, { hasMfa: !!user.totpSecret, context: [user.email.split('@')[0], this.siteName] });
    if (!policy.ok) return { ok: false, status: 400, message: 'Please choose a stronger password.', problems: policy.problems };
    user.passwordHash = await hashPassword(newPassword);
    const n = this.sessions.revokeAll(user.email); // kick out anyone who had the old password
    this.throttle.unlock(user.email);
    await this.notify(user.email, `Your ${this.siteName} password was changed`, 'If this wasn\'t you, contact us right away.');
    this.log.security('password_reset', { email: user.email, sessionsRevoked: n });
    return { ok: true, status: 200, message: 'Password updated. You have been logged out on all devices.' };
  }

  /* ---------------- Recovery details ---------------- */
  /** Changing the email needs the current password, and the OLD address is warned. */
  async changeEmail(token, currentPassword, newEmail) {
    const s = this.sessions.get(token);
    if (!s) return { ok: false, status: 401 };
    const user = this.users.get(s.userId);
    if (!(await verifyPassword(String(currentPassword ?? ''), user.passwordHash))) {
      this.log.security('change_email_bad_password', { email: user.email });
      return { ok: false, status: 401, message: MESSAGES.badLogin };
    }
    newEmail = normEmail(newEmail);
    if (this.users.has(newEmail)) return { ok: false, status: 400, message: 'That email can\'t be used.' };
    await this.notify(user.email, `Your ${this.siteName} email is being changed`, `It is being changed to ${newEmail}. If this wasn't you, reset your password now.`);
    this.users.delete(user.email);
    const oldEmail = user.email;
    user.email = newEmail;
    this.users.set(newEmail, user);
    this.sessions.revokeAll(oldEmail);
    this.log.security('email_changed', { from: oldEmail, to: newEmail });
    return { ok: true, status: 200, message: 'Email changed. Please log in again.' };
  }
}
