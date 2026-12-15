/**
 * safeLogger.js: from research note: breaches_lessons.md
 *
 *  - Twitter 2018: a bug wrote passwords to an internal log → 330M+ users told to reset.
 *  - Facebook 2019: internal apps logged plain-text passwords since ~2012 → €91M fine (2024).
 *  Lesson: redact secrets automatically, and never log whole request bodies.
 */

const SECRET_KEYS = /pass(word|wd|phrase)?|^pw$|^pwd$|secret|token|api[-_]?key|authorization|cookie|^session$|^(?:otp|totp|mfa_?code|backup_?code|code)$|credit_?card|card_?number|^cvv$|^ssn$|private[-_]?key/i;
const SECRET_VALUES = [
  /\b(?:sk_live_|rk_live_|sk-|gh[pousr]_|github_pat_|AIza|xox[abprs]-)[A-Za-z0-9_-]{10,}/g, // API tokens
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,                    // AWS keys
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, // JWTs
];
// Card numbers: 13–19 digits that pass the Luhn check (so timestamps aren't redacted).
const CARD = /\b(?:\d[ -]?){12,18}\d\b/g;
function luhnOk(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return sum % 10 === 0;
}

const REDACTED = '[REDACTED]';

/** Deep-copy `value`, replacing secrets. Safe for circular objects. */
export function redact(value, seen = new WeakSet()) {
  if (typeof value === 'string') {
    const cleaned = SECRET_VALUES.reduce((s, re) => s.replace(re, REDACTED), value);
    return cleaned.replace(CARD, (m) => (/[ -]/.test(m) || m.length >= 15) && luhnOk(m.replace(/\D/g, '')) ? REDACTED : m);
  }
  if (value === null || typeof value !== 'object') return value;
  if (seen.has(value)) return '[Circular]';
  seen.add(value);
  if (value instanceof Error) return { name: value.name, message: redact(value.message, seen) };
  if (Array.isArray(value)) return value.map((v) => redact(v, seen));
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    out[k] = SECRET_KEYS.test(k) ? REDACTED : redact(v, seen);
  }
  return out;
}

/**
 * Structured JSON logger that redacts by default.
 * Usage: log.info('login_failed', { email, ip });   ← log the EVENT, not the password
 */
export function createLogger({ write = (line) => process.stdout.write(line + '\n'), service = 'app' } = {}) {
  const emit = (level, event, data = {}) => {
    write(JSON.stringify({ time: new Date().toISOString(), level, service, event, ...redact(data) }));
  };
  return {
    info: (event, data) => emit('info', event, data),
    warn: (event, data) => emit('warn', event, data),
    error: (event, data) => emit('error', event, data),
    security: (event, data) => emit('security', event, data), // feed these to alerts
  };
}
