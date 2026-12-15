/**
 * Each test proves one lesson from the research notes actually works.
 * Run with:  npm test   (or  node --test test/)
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import { hashPassword, verifyPassword, checkPasswordPolicy, needsRehash, algorithm } from '../lib/passwords.js';
import { totp, verifyTotp, generateSecret, generateBackupCodes, useBackupCode, base32Encode } from '../lib/totp.js';
import { SessionStore } from '../lib/sessions.js';
import { RateLimiter, LoginThrottle, SpikeMonitor } from '../lib/rateLimiter.js';
import { redact, createLogger } from '../lib/safeLogger.js';
import { securityHeaders, createNonce, serializeCookie, createCsrf, escapeHtml, html, raw, isCrossSiteRequest } from '../lib/webSecurity.js';
import { encryptField, decryptField, minimize, applyRetention, loadKey, mask } from '../lib/dataProtection.js';
import { buildSecurityTxt, checkSecurityTxt, isHoneypotTripped, verifyTurnstile } from '../lib/disclosure.js';
import { AccessControl, incidentPlan } from '../lib/adminAccess.js';
import { AuthService, MESSAGES } from '../lib/authService.js';

/* ---------- account_protection.md ---------- */

test('passwords: Argon2id/scrypt hash, salted, verifies, no plain text (LinkedIn 2012)', async () => {
  const h1 = await hashPassword('correct horse battery staple');
  const h2 = await hashPassword('correct horse battery staple');
  assert.match(h1, /^(argon2id|scrypt)\$/);
  assert.notEqual(h1, h2, 'same password → different hash (random salt)');
  assert.ok(!h1.includes('correct horse'), 'password is not stored');
  assert.equal(await verifyPassword('correct horse battery staple', h1), true);
  assert.equal(await verifyPassword('wrong password here!!', h1), false);
  assert.equal(needsRehash(h1), false);
  console.log(`      using ${algorithm}`);
});

test('password policy follows NIST 2025: 15 / 8 with MFA, no symbol rules, blocks common', () => {
  assert.equal(checkPasswordPolicy('short').ok, false);
  assert.equal(checkPasswordPolicy('elevenchars').ok, false, '11 chars, no MFA');
  assert.equal(checkPasswordPolicy('elevenchars', { hasMfa: true }).ok, true, '8+ is fine with MFA');
  assert.equal(checkPasswordPolicy('all lowercase words only').ok, true, 'no "must have a symbol" rule');
  assert.equal(checkPasswordPolicy('passwordpassword').ok, false, 'common password blocked');
  assert.equal(checkPasswordPolicy('keoni-is-the-best-student', { context: ['keoni'] }).ok, false, 'no username in password');
});

test('TOTP matches the RFC 6238 test vector and blocks replay', () => {
  const secret = base32Encode(Buffer.from('12345678901234567890'));
  // RFC 6238 Appendix B: time 59s → 94287082 (8 digits) → last 6 = 287082
  assert.equal(totp(secret, 59_000), '287082');
  const s = generateSecret();
  const code = totp(s);
  const first = verifyTotp(s, code);
  assert.equal(first.ok, true);
  assert.equal(verifyTotp(s, code, { lastUsedStep: first.step }).ok, false, 'same code cannot be reused');
  assert.equal(verifyTotp(s, '000000x').ok, false);
});

test('backup codes work exactly once', () => {
  const { codes, hashes } = generateBackupCodes();
  assert.equal(codes.length, 10);
  const left = useBackupCode(codes[0], hashes);
  assert.equal(left.length, 9);
  assert.equal(useBackupCode(codes[0], left), null);
});

test('sessions: tokens hashed, new-device alert, log out everywhere (Facebook 2018)', () => {
  const alerts = [];
  const store = new SessionStore({ onNewDevice: (a) => alerts.push(a) });
  const t1 = store.create('amy', { userAgent: 'Laptop' });
  const t2 = store.create('amy', { userAgent: 'Phone' });
  store.create('bob', { userAgent: 'Laptop' });
  assert.equal(alerts.length, 1, 'alert only for the 2nd, new device');
  assert.ok(![...store.sessions.keys()].includes(t1), 'raw token is not stored');
  assert.equal(store.list('amy').length, 2);
  assert.ok(!JSON.stringify(store.list('amy')).includes(t1), 'list never shows tokens');
  assert.equal(store.revokeAll('amy', { exceptToken: t2 }), 1);
  assert.equal(store.get(t1), null);
  assert.ok(store.get(t2));
  assert.equal(store.list('bob').length, 1, 'other users untouched');
});

/* ---------- bug_bounty_abuse_defense.md ---------- */

test('rate limiter blocks after the limit and gives Retry-After (Snapchat 2014)', () => {
  const rl = new RateLimiter({ limit: 3, windowMs: 60_000 });
  const t = 1_000_000;
  assert.equal(rl.hit('ip', t).allowed, true);
  rl.hit('ip', t + 1); rl.hit('ip', t + 2);
  const blocked = rl.hit('ip', t + 3);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSec > 0);
  assert.equal(rl.hit('ip', t + 61_000).allowed, true, 'window slides');
});

test('login throttle: per-account limit and lockout after 100 failures (NIST)', () => {
  const lt = new LoginThrottle({ perAccount: new RateLimiter({ limit: 5, windowMs: 60_000 }) });
  for (let i = 0; i < 5; i++) assert.equal(lt.check(`ip${i}`, 'a@b.com').allowed, true);
  assert.equal(lt.check('ip-new', 'A@B.com').reason, 'account', 'rotating IPs does not help');
  const lt2 = new LoginThrottle({ maxConsecutiveFailures: 3 });
  for (let i = 0; i < 3; i++) lt2.recordFailure('x@y.com');
  assert.equal(lt2.check('1.2.3.4', 'x@y.com').reason, 'locked');
});

test('spike monitor raises one alert when failures surge', () => {
  const alerts = [];
  const m = new SpikeMonitor({ threshold: 5, windowMs: 1000, onSpike: (a) => alerts.push(a) });
  for (let i = 0; i < 20; i++) m.record('login_failed', 10_000 + i);
  assert.equal(alerts.length, 1);
});

test('security.txt: valid file built; expired file rejected (X 2024)', () => {
  const now = new Date('2026-12-08T00:00:00Z');
  const txt = buildSecurityTxt({ contact: 'mailto:sec@site.example', expires: new Date('2027-06-01T00:00:00Z') }, now);
  assert.match(txt, /^Contact: mailto:sec@site\.example\nExpires: 2027-06-01T00:00:00Z\n$/);
  assert.equal(checkSecurityTxt(txt, now).ok, true);
  assert.throws(() => buildSecurityTxt({ contact: 'mailto:a@b.c', expires: new Date('2024-01-01') }, now), /past/);
  const xLike = 'Contact: https://hackerone.com/x\nExpires: 2024-01-01T05:00:00.000Z\n';
  assert.match(checkSecurityTxt(xLike, now).problems[0], /Expired on 2024-01-01/);
  assert.equal(checkSecurityTxt('<!DOCTYPE html><html>', now).ok, false);
});

test('honeypot catches simple bots; Turnstile fails closed', async () => {
  assert.equal(isHoneypotTripped({ website: 'http://spam' }), true);
  assert.equal(isHoneypotTripped({ website: '' }), false);
  const ok = await verifyTurnstile('tok', '1.1.1.1', { secret: 's', fetchFn: async () => ({ json: async () => ({ success: true }) }) });
  const down = await verifyTurnstile('tok', '1.1.1.1', { secret: 's', fetchFn: async () => { throw new Error('network'); } });
  assert.equal(ok, true);
  assert.equal(down, false);
});

/* ---------- breaches_lessons.md ---------- */

test('logger never writes passwords or tokens (Twitter 2018, Facebook €91M)', () => {
  const lines = [];
  const log = createLogger({ write: (l) => lines.push(l) });
  log.info('login', { email: 'a@b.com', password: 'hunter2hunter2', headers: { authorization: 'Bearer abc', cookie: 'sid=xyz' }, note: 'key sk_live_51Habcdefghijklmnop' });
  const out = lines[0];
  assert.ok(!out.includes('hunter2'));
  assert.ok(!out.includes('Bearer abc'));
  assert.ok(!out.includes('sk_live_51H'));
  assert.ok(out.includes('a@b.com'), 'useful, non-secret data is kept');
  assert.equal(redact({ at: 1765152000000 }).at, 1765152000000, 'timestamps are not mistaken for card numbers');
  assert.equal(redact('card 4111 1111 1111 1111'), 'card [REDACTED]');
});

test('admin tools: least privilege, MFA + reason for sensitive actions, tamper-evident log (Twitter 2020)', () => {
  const alerts = [];
  const ac = new AccessControl({ onAlert: (a) => alerts.push(a) });
  const support = { id: 'sam', role: 'support' };
  assert.equal(ac.authorize(support, 'account:change_email', { target: 'elon' }).allowed, false);
  const admin = { id: 'ada', role: 'admin', phishingResistantMfa: true, mfaVerifiedAt: Date.now() };
  assert.equal(ac.authorize(admin, 'account:change_email', { target: 'u1' }).allowed, false, 'needs a reason');
  assert.equal(ac.authorize(admin, 'account:change_email', { target: 'u1', reason: 'Ticket #812, ID verified' }).allowed, true);
  assert.equal(ac.authorize({ ...admin, phishingResistantMfa: false }, 'account:reset_mfa', { reason: 'Ticket #813 verified' }).allowed, false, 'SMS/TOTP admins cannot do it');
  assert.equal(ac.log.length, 4);
  assert.ok(alerts.length >= 2);
  assert.equal(ac.verifyLog(), true);
  ac.log[1] = { ...ac.log[1], target: 'someone-else' };
  assert.equal(ac.verifyLog(), false, 'editing history is detected');
  assert.equal(incidentPlan().length, 5);
});

/* ---------- web_app_security.md ---------- */

test('headers: strict nonce CSP like YouTube, HSTS, anti-clickjacking', () => {
  const nonce = createNonce();
  const h = securityHeaders({ nonce });
  assert.match(h['Content-Security-Policy'], new RegExp(`'nonce-${nonce.replace(/[+/=]/g, '\\$&')}' 'strict-dynamic'`));
  assert.ok(!h['Content-Security-Policy'].includes('unsafe-inline'));
  assert.match(h['Content-Security-Policy'], /frame-ancestors 'none'/);
  assert.equal(h['X-Frame-Options'], 'DENY');
  assert.equal(h['X-Content-Type-Options'], 'nosniff');
  assert.match(h['Strict-Transport-Security'], /max-age=63072000/);
  assert.ok(securityHeaders({ nonce, reportOnly: true })['Content-Security-Policy-Report-Only']);
  assert.notEqual(createNonce(), createNonce());
});

test('cookies are Secure; HttpOnly; SameSite=Lax by default', () => {
  assert.equal(serializeCookie('sid', 'abc'), 'sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax');
});

test('CSRF tokens are tied to one session and can\'t be forged', () => {
  const c = createCsrf(crypto.randomBytes(32).toString('hex'));
  const tok = c.issue('session-A');
  assert.equal(c.verify('session-A', tok), true);
  assert.equal(c.verify('session-B', tok), false);
  assert.equal(c.verify('session-A', tok.slice(0, -2) + 'xx'), false);
  assert.equal(isCrossSiteRequest({ 'sec-fetch-site': 'cross-site' }), true);
  assert.equal(isCrossSiteRequest({ 'sec-fetch-site': 'same-origin' }), false);
});

test('html`` escapes by default like XHP/React; raw() is opt-in', () => {
  const evil = '<img src=x onerror=alert(1)>';
  assert.equal(escapeHtml(evil), '&lt;img src=x onerror=alert(1)&gt;');
  assert.equal(html`<p>Hi ${evil}</p>`, '<p>Hi &lt;img src=x onerror=alert(1)&gt;</p>');
  assert.equal(html`<p>${raw('<b>ok</b>')}</p>`, '<p><b>ok</b></p>');
});

/* ---------- encryption_privacy.md ---------- */

test('field encryption: AES-256-GCM, key from env, tamper & copy-paste detected', () => {
  const key = loadKey('K', { K: crypto.randomBytes(32).toString('base64') });
  const enc = encryptField('+1 555 0100', key, 'user:42:phone');
  assert.ok(!enc.includes('555'));
  assert.notEqual(enc, encryptField('+1 555 0100', key, 'user:42:phone'), 'random IV each time');
  assert.equal(decryptField(enc, key, 'user:42:phone'), '+1 555 0100');
  assert.throws(() => decryptField(enc, key, 'user:43:phone'), 'moved to another user → fails');
  const parts = enc.split('.');
  parts[3] = Buffer.from('tampered').toString('base64url');
  assert.throws(() => decryptField(parts.join('.'), key, 'user:42:phone'), 'tampering detected');
  assert.throws(() => loadKey('MISSING', {}), /not set/);
});

test('minimise data, apply retention, mask for support staff (Discord 2025, LinkedIn €310M)', () => {
  assert.deepEqual(minimize({ email: 'a@b.c', password: 'p', idPhoto: '...', isAdmin: true }, ['email', 'password']), { email: 'a@b.c', password: 'p' });
  const now = Date.now();
  const r = applyRetention([{ createdAt: now }, { createdAt: now - 40 * 864e5 }], 30, now);
  assert.equal(r.deleted, 1);
  assert.equal(mask('4111111111114821'), '•••• 4821');
});

/* ---------- everything together ---------- */

test('AuthService: no account enumeration in login, signup or reset (Twitter 2022, Facebook 533M)', async () => {
  const sent = [];
  const auth = new AuthService({ logger: createLogger({ write: () => {} }), notify: async (to, subject) => sent.push({ to, subject }), applyDelays: false });
  const pw = 'a long and memorable passphrase';
  await auth.signup({ email: 'amy@example.com', password: pw });

  const wrongPw = await auth.login({ email: 'amy@example.com', password: 'not the right one at all', ip: '1.1.1.1' });
  const noUser = await auth.login({ email: 'nobody@example.com', password: 'not the right one at all', ip: '1.1.1.1' });
  assert.deepEqual([wrongPw.status, wrongPw.message], [noUser.status, noUser.message], 'identical answers');
  assert.equal(wrongPw.message, MESSAGES.badLogin);

  const s1 = await auth.signup({ email: 'amy@example.com', password: 'another long passphrase here' });
  const s2 = await auth.signup({ email: 'new@example.com', password: 'another long passphrase here' });
  assert.equal(s1.message, s2.message, 'sign-up does not reveal existing accounts');
  assert.ok(sent.some((m) => m.to === 'amy@example.com' && /Sign-up attempt/.test(m.subject)), 'real owner is warned');

  const r1 = await auth.requestPasswordReset('amy@example.com');
  const r2 = await auth.requestPasswordReset('ghost@example.com');
  assert.equal(r1.message, r2.message);

  const ok = await auth.login({ email: 'AMY@example.com ', password: pw, ip: '1.1.1.1' });
  assert.equal(ok.ok, true);
  assert.ok(ok.token.length >= 40);
});

test('AuthService: throttles brute force with HTTP 429', async () => {
  const auth = new AuthService({
    logger: createLogger({ write: () => {} }), applyDelays: false,
    throttle: new LoginThrottle({ perAccount: new RateLimiter({ limit: 3, windowMs: 60_000 }) }),
  });
  await auth.signup({ email: 'bo@example.com', password: 'a long and memorable passphrase' });
  for (let i = 0; i < 3; i++) await auth.login({ email: 'bo@example.com', password: 'guess number ' + i, ip: `9.9.9.${i}` });
  const r = await auth.login({ email: 'bo@example.com', password: 'a long and memorable passphrase', ip: '8.8.8.8' });
  assert.equal(r.status, 429);
});

test('AuthService: 2FA required once enabled; reset logs out every device', async () => {
  const sent = [];
  const auth = new AuthService({ logger: createLogger({ write: () => {} }), notify: async (to, subject, text) => sent.push({ to, subject, text }), applyDelays: false });
  const pw = 'a long and memorable passphrase';
  await auth.signup({ email: 'cy@example.com', password: pw });
  const { secret } = auth.startTotpSetup('cy@example.com');
  const setup = auth.confirmTotpSetup('cy@example.com', secret, totp(secret, Date.now() - 30_000));
  assert.equal(setup.ok, true);
  assert.equal(setup.backupCodes.length, 10);

  const noCode = await auth.login({ email: 'cy@example.com', password: pw });
  assert.equal(noCode.needMfa, true);
  const withBackup = await auth.login({ email: 'cy@example.com', password: pw, code: setup.backupCodes[0] });
  assert.equal(withBackup.ok, true);
  const second = await auth.login({ email: 'cy@example.com', password: pw, code: setup.backupCodes[1], userAgent: 'Phone' });
  assert.equal(auth.sessions.list('cy@example.com').length, 2);

  await auth.requestPasswordReset('cy@example.com');
  const link = sent.find((m) => /Reset your/.test(m.subject)).text;
  const token = link.split('token=')[1];
  const done = await auth.resetPassword(token, 'a brand new long passphrase');
  assert.equal(done.ok, true);
  assert.equal(auth.sessions.get(second.token), null, 'old sessions are gone');
  assert.equal((await auth.resetPassword(token, 'yet another long passphrase')).ok, false, 'reset link is single-use');
});
