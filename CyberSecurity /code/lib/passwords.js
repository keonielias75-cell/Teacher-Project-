/**
 * passwords.js: from research note: account_protection.md
 *
 * Lessons turned into code:
 *  - Hash with Argon2id (OWASP: m ≥ 19 MiB, t = 2, p = 1). Fall back to scrypt
 *    (OWASP's second choice) on Node versions without built-in Argon2.
 *  - Never store plain text or a fast hash (LinkedIn 2012: unsalted SHA-1, ~117M cracked).
 *  - NIST SP 800-63B-4 (2025) rules: ≥15 chars when the password is the only
 *    factor, ≥8 with MFA, accept at least 64, no "must contain a symbol" rules,
 *    and block common / breached passwords.
 */
import crypto from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(crypto.scrypt);

// OWASP Password Storage Cheat Sheet parameters
const ARGON2 = { memory: 19456 /* KiB = 19 MiB */, passes: 2, parallelism: 1, tagLength: 32 };
const SCRYPT = { N: 2 ** 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024, keylen: 32 };

const HAS_ARGON2 = typeof crypto.argon2 === 'function';

function argon2id(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.argon2('argon2id', { message: password, nonce: salt, ...ARGON2 }, (err, key) =>
      err ? reject(err) : resolve(key));
  });
}

/**
 * Hash a password. The result is a self-describing string, so you can raise
 * the cost later and still verify old hashes.
 *   argon2id$m=19456,t=2,p=1$<salt b64>$<hash b64>
 */
export async function hashPassword(password) {
  if (typeof password !== 'string') throw new TypeError('password must be a string');
  const salt = crypto.randomBytes(16); // a unique random salt per password
  if (HAS_ARGON2) {
    const key = await argon2id(password, salt);
    return `argon2id$m=${ARGON2.memory},t=${ARGON2.passes},p=${ARGON2.parallelism}$${salt.toString('base64')}$${key.toString('base64')}`;
  }
  const key = await scryptAsync(password, salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, maxmem: SCRYPT.maxmem });
  return `scrypt$N=${SCRYPT.N},r=${SCRYPT.r},p=${SCRYPT.p}$${salt.toString('base64')}$${key.toString('base64')}`;
}

/** Check a password against a stored hash in constant time. */
export async function verifyPassword(password, stored) {
  if (typeof password !== 'string' || typeof stored !== 'string') return false;
  const [algo, params, saltB64, hashB64] = stored.split('$');
  if (!saltB64 || !hashB64) return false;
  const salt = Buffer.from(saltB64, 'base64');
  const expected = Buffer.from(hashB64, 'base64');
  const p = Object.fromEntries(params.split(',').map((kv) => kv.split('=')).map(([k, v]) => [k, Number(v)]));
  let actual;
  if (algo === 'argon2id' && HAS_ARGON2) {
    actual = await new Promise((resolve, reject) =>
      crypto.argon2('argon2id', { message: password, nonce: salt, memory: p.m, passes: p.t, parallelism: p.p, tagLength: expected.length },
        (err, key) => (err ? reject(err) : resolve(key))));
  } else if (algo === 'scrypt') {
    actual = await scryptAsync(password, salt, expected.length, { N: p.N, r: p.r, p: p.p, maxmem: SCRYPT.maxmem });
  } else {
    return false;
  }
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

/** True if the stored hash uses weaker settings than today's, so re-hash it at next login. */
export function needsRehash(stored) {
  if (HAS_ARGON2) return !stored.startsWith(`argon2id$m=${ARGON2.memory},t=${ARGON2.passes},p=${ARGON2.parallelism}$`);
  return !stored.startsWith(`scrypt$N=${SCRYPT.N},`);
}

/* ------------------------------------------------------------------ */
/* NIST password policy                                                 */
/* ------------------------------------------------------------------ */

// A tiny sample. In a real site, load a big list (e.g. the top 100k leaked passwords).
const COMMON = new Set([
  'password', 'password1', 'password123', '123456', '12345678', '123456789', '1234567890',
  'qwerty', 'qwertyuiop', 'abc123', 'letmein', 'welcome', 'iloveyou', 'admin', 'monkey',
  'dragon', 'football', 'baseball', 'sunshine', 'princess', '111111', '000000',
  'passwordpassword', 'qwerty123456789', 'iloveyouiloveyou', 'aaaaaaaaaaaaaaa',
]);

const MAX_LENGTH = 256; // NIST: accept at least 64. A cap stops "hash a 10MB password" abuse.

/**
 * Check a new password using NIST SP 800-63B-4 rules.
 * @param {string} password
 * @param {{ hasMfa?: boolean, context?: string[] }} opts  context = words like the
 *        username or site name that shouldn't be the password.
 * @returns {{ ok: boolean, problems: string[] }}
 */
export function checkPasswordPolicy(password, { hasMfa = false, context = [] } = {}) {
  const problems = [];
  const min = hasMfa ? 8 : 15;
  const length = [...password].length; // count emoji / accents as one character each
  if (length < min) problems.push(`Use at least ${min} characters${hasMfa ? '' : ' (or turn on two-step login to allow 8)'}.`);
  if (length > MAX_LENGTH) problems.push(`Use at most ${MAX_LENGTH} characters.`);
  const lower = password.toLowerCase();
  if (COMMON.has(lower)) problems.push('That password is on the list of most common passwords.');
  if (/^(.)\1+$/.test(password)) problems.push('Don\'t repeat one character.');
  for (const word of context) {
    if (word && word.length >= 3 && lower.includes(word.toLowerCase())) {
      problems.push('Don\'t include your username, email or the site name.');
      break;
    }
  }
  // Deliberately NO "must contain a symbol / number / capital" rules: NIST says not to.
  return { ok: problems.length === 0, problems };
}

/**
 * Optional: ask Have I Been Pwned whether a password appeared in a breach.
 * Uses k-anonymity: only the first 5 characters of the SHA-1 hash leave your
 * server, so HIBP never learns the password. (SHA-1 here is fine: it is a
 * lookup key, not how we store the password.)
 * @returns {Promise<number>} how many times it was seen in breaches (0 = not found)
 */
export async function pwnedCount(password, fetchFn = globalThis.fetch) {
  const sha1 = crypto.createHash('sha1').update(password).digest('hex').toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);
  const res = await fetchFn(`https://api.pwnedpasswords.com/range/${prefix}`, {
    headers: { 'Add-Padding': 'true' },
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) throw new Error(`HIBP returned ${res.status}`);
  const body = await res.text();
  for (const line of body.split('\n')) {
    const [s, count] = line.trim().split(':');
    if (s === suffix) return Number(count) || 0;
  }
  return 0;
}

export const algorithm = HAS_ARGON2 ? 'argon2id' : 'scrypt';
