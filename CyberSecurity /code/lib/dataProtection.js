/**
 * dataProtection.js: from research note: encryption_privacy.md
 *
 *  - "Encrypt sensitive fields with a key stored outside the database."
 *  - Key custody matters most: X Chat keeps keys on its own servers behind a
 *    4-digit PIN, so X admits "a malicious insider or X itself" could read chats.
 *    Here the key lives in an environment variable, never next to the data.
 *  - Data minimisation: LinkedIn €310M (2024) and TikTok €530M (2025) fines.
 *    "Data you never collect cannot leak."
 *  - Discord 2025: ~70,000 ID photos leaked from a vendor. Set deletion periods.
 */
import crypto from 'node:crypto';

const VERSION = 'v1';

/**
 * Load the 32-byte key from an environment variable (base64).
 * Make one with:  node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
 */
export function loadKey(envName = 'DATA_ENCRYPTION_KEY', env = process.env) {
  const b64 = env[envName];
  if (!b64) throw new Error(`${envName} is not set. Put it in .env (and keep .env in .gitignore)`);
  const key = Buffer.from(b64, 'base64');
  if (key.length !== 32) throw new Error(`${envName} must be 32 bytes (base64)`);
  return key;
}

/**
 * Encrypt one field with AES-256-GCM (authenticated: tampering is detected).
 * `context` (e.g. "user:42:phone") is bound to the ciphertext, so an attacker can't
 * copy one user's encrypted phone number into another user's row.
 * Output: "v1.<iv>.<tag>.<ciphertext>" (all base64url)
 */
export function encryptField(plaintext, key, context = '') {
  const iv = crypto.randomBytes(12); // never reuse an IV with the same key
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(context));
  const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return [VERSION, iv, tag, ct].map((x) => (Buffer.isBuffer(x) ? x.toString('base64url') : x)).join('.');
}

export function decryptField(payload, key, context = '') {
  const [version, ivB, tagB, ctB] = String(payload).split('.');
  if (version !== VERSION || !ivB || !tagB || ctB === undefined) throw new Error('Unrecognised encrypted value');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivB, 'base64url'));
  decipher.setAAD(Buffer.from(context));
  decipher.setAuthTag(Buffer.from(tagB, 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(ctB, 'base64url')), decipher.final()]).toString('utf8');
}

/**
 * Keep only the fields you have a reason to collect. Everything else is dropped
 * before it ever reaches your database.
 *   minimize(req.body, ['email', 'displayName'])
 */
export function minimize(data, allowedFields) {
  const out = {};
  for (const f of allowedFields) if (Object.hasOwn(data ?? {}, f)) out[f] = data[f];
  return out;
}

/**
 * Delete records older than their retention period.
 * @param {Array<{createdAt:number}>} records
 * @param {number} retentionDays
 * @returns {{ kept: any[], deleted: number }}
 */
export function applyRetention(records, retentionDays, now = Date.now()) {
  const cutoff = now - retentionDays * 24 * 3600e3;
  const kept = records.filter((r) => r.createdAt >= cutoff);
  return { kept, deleted: records.length - kept.length };
}

/** Show only the end of a value in the UI or support tools, e.g. "•••• 4821". */
export function mask(value, visible = 4) {
  const s = String(value ?? '');
  return s.length <= visible ? '•'.repeat(s.length) : '•••• ' + s.slice(-visible);
}
