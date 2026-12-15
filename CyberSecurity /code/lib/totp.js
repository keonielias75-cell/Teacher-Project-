/**
 * totp.js: from research note: account_protection.md
 *
 * Two-step login with an authenticator app (TOTP, RFC 6238), plus one-time backup codes.
 *  - Every platform studied offers authenticator apps; LinkedIn calls it the "preferred" method.
 *  - SMS is "restricted" under NIST (SIM swaps: Reddit 2018 lost data through intercepted SMS).
 *  - Backup codes make recovery harder to abuse than login (Instagram recovery abuse).
 *
 * Note: TOTP codes can still be phished live (Reddit 2023). For admins, prefer
 * passkeys/security keys (WebAuthn) through a maintained library.
 */
import crypto from 'node:crypto';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(str) {
  const clean = str.toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx === -1) throw new Error('Invalid base32 character');
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

/** A new random secret (160 bits, as RFC 4226 recommends), base32 for authenticator apps. */
export function generateSecret() {
  return base32Encode(crypto.randomBytes(20));
}

/** The 6-digit code for a given time. */
export function totp(secret, timeMs = Date.now(), step = 30, digits = 6) {
  const counter = Math.floor(timeMs / 1000 / step);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', base32Decode(secret)).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const bin = ((hmac[offset] & 0x7f) << 24) | (hmac[offset + 1] << 16) | (hmac[offset + 2] << 8) | hmac[offset + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

/**
 * Check a code, allowing one 30-second step of clock drift either way.
 * Pass lastUsedStep to stop the same code being replayed.
 * @returns {{ ok: boolean, step?: number }}
 */
export function verifyTotp(secret, code, { timeMs = Date.now(), window = 1, lastUsedStep = -1 } = {}) {
  if (!/^\d{6}$/.test(String(code))) return { ok: false };
  const now = Math.floor(timeMs / 1000 / 30);
  for (let w = -window; w <= window; w++) {
    const step = now + w;
    if (step <= lastUsedStep) continue; // already used: block replay
    const expected = totp(secret, step * 30 * 1000);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(String(code)))) return { ok: true, step };
  }
  return { ok: false };
}

/** Link to show as a QR code so the user can add the account to their app. */
export function otpauthUri(secret, accountName, issuer) {
  const label = encodeURIComponent(`${issuer}:${accountName}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

/* ---------------- Backup codes ---------------- */

/**
 * Make 10 one-time backup codes. Show `codes` to the user ONCE; store only `hashes`.
 * Backup codes are long and random, so a fast SHA-256 hash is fine here (unlike passwords).
 */
export function generateBackupCodes(count = 10) {
  const codes = [];
  for (let i = 0; i < count; i++) {
    const raw = base32Encode(crypto.randomBytes(8)).slice(0, 10).toLowerCase();
    codes.push(`${raw.slice(0, 5)}-${raw.slice(5)}`);
  }
  return { codes, hashes: codes.map(hashBackupCode) };
}

export function hashBackupCode(code) {
  return crypto.createHash('sha256').update(code.toLowerCase().replace(/[^a-z2-7]/g, '')).digest('hex');
}

/** Use a backup code: returns the remaining hashes, or null if the code is wrong. */
export function useBackupCode(code, hashes) {
  const h = hashBackupCode(code);
  const idx = hashes.findIndex((x) => crypto.timingSafeEqual(Buffer.from(x), Buffer.from(h)));
  if (idx === -1) return null;
  return hashes.filter((_, i) => i !== idx); // each code works only once
}
