/**
 * webSecurity.js: from research note: web_app_security.md
 *
 *  - Strict nonce CSP like YouTube's (Google 2016: 94.72% of allow-list CSPs were bypassable).
 *  - HSTS: every big site sends it; Firesheep (2010) is why HTTPS became universal.
 *  - Anti-clickjacking (Facebook & Discord send X-Frame-Options: DENY).
 *  - Cookies: Secure; HttpOnly; SameSite=Lax (Chrome default since 2020).
 *  - CSRF tokens on top of SameSite (OWASP: SameSite "does not replace a proper CSRF
 *    defense"). TikTok (tt_csrf_token) and X (ct0) visibly use them.
 *  - Auto-escaping output (Meta XHP 2010 → React JSX).
 */
import crypto from 'node:crypto';

/* ---------------- Security headers ---------------- */

/** A fresh random nonce for each response. Put it on every <script nonce="…">. */
export function createNonce() {
  return crypto.randomBytes(16).toString('base64');
}

/**
 * The headers to send with every response.
 * @param {{ nonce: string, reportOnly?: boolean, reportUri?: string, hsts?: boolean }} opts
 *  Start with reportOnly: true (Google's advice), then switch to enforcing.
 */
export function securityHeaders({ nonce, reportOnly = false, reportUri, hsts = true } = {}) {
  if (!nonce) throw new Error('securityHeaders needs a nonce: call createNonce() per response');
  const csp = [
    `script-src 'nonce-${nonce}' 'strict-dynamic'`,
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'",
    "require-trusted-types-for 'script'",
    ...(reportUri ? [`report-uri ${reportUri}`] : []),
  ].join('; ');
  const headers = {
    [reportOnly ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy']: csp,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Cross-Origin-Opener-Policy': 'same-origin',
  };
  // Only send HSTS over HTTPS. Sending it while testing on http://localhost is harmless but pointless.
  if (hsts) headers['Strict-Transport-Security'] = 'max-age=63072000; includeSubDomains';
  return headers;
}

/* ---------------- Cookies ---------------- */

/**
 * Build a Set-Cookie value with safe defaults. You must opt OUT of safety, not in.
 * The "__Host-" prefix makes browsers refuse the cookie unless it is Secure, Path=/ and has no Domain.
 */
export function serializeCookie(name, value, {
  maxAgeSec, httpOnly = true, secure = true, sameSite = 'Lax', path = '/',
} = {}) {
  if (!/^[\w!#$%&'*+.^`|~-]+$/.test(name)) throw new Error('Invalid cookie name');
  const parts = [`${name}=${encodeURIComponent(value)}`, `Path=${path}`];
  if (maxAgeSec !== undefined) parts.push(`Max-Age=${Math.floor(maxAgeSec)}`);
  if (secure) parts.push('Secure');
  if (httpOnly) parts.push('HttpOnly');
  if (sameSite) parts.push(`SameSite=${sameSite}`);
  return parts.join('; ');
}

export function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 1) continue;
    const k = part.slice(0, i).trim();
    try { out[k] = decodeURIComponent(part.slice(i + 1).trim()); } catch { /* ignore bad cookie */ }
  }
  return out;
}

/* ---------------- CSRF ---------------- */

/**
 * Signed, session-bound CSRF tokens (OWASP "HMAC CSRF token" pattern).
 * The token is tied to the session, so a token stolen for one user is useless for another.
 */
export function createCsrf(secret) {
  if (!secret || secret.length < 32) throw new Error('CSRF secret must be at least 32 characters (keep it in an env variable)');
  const sign = (sessionId, rand) => crypto.createHmac('sha256', secret).update(`${sessionId}!${rand}`).digest('base64url');
  return {
    issue(sessionId) {
      const rand = crypto.randomBytes(16).toString('base64url');
      return `${rand}.${sign(sessionId, rand)}`;
    },
    verify(sessionId, token) {
      if (typeof token !== 'string' || !token.includes('.')) return false;
      const [rand, mac] = token.split('.');
      const expected = Buffer.from(sign(sessionId, rand));
      const given = Buffer.from(mac);
      return expected.length === given.length && crypto.timingSafeEqual(expected, given);
    },
  };
}

/**
 * Fetch-Metadata check: an extra CSRF layer. Browsers tell you where a request came from.
 * Reject state-changing requests that came from another site.
 */
export function isCrossSiteRequest(headers) {
  const site = headers['sec-fetch-site'];
  return site !== undefined && site !== 'same-origin' && site !== 'none';
}

/* ---------------- Output escaping ---------------- */

const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

/** Escape text for HTML. Use for EVERY value you put into a page. */
export function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ESC[c]);
}

/**
 * Tagged template that escapes every ${value} automatically, so you'd have to
 * go out of your way to inject raw HTML (the XHP / React idea).
 *   html`<p>Hello ${name}</p>`
 * To insert trusted markup on purpose, wrap it: html`<div>${raw(trustedHtml)}</div>`
 */
export function html(strings, ...values) {
  return strings.reduce((out, str, i) => {
    if (i === 0) return str;
    const v = values[i - 1];
    const safe = v && v.__trustedHtml ? v.value
      : Array.isArray(v) ? v.map((x) => (x && x.__trustedHtml ? x.value : escapeHtml(x))).join('')
      : escapeHtml(v);
    return out + safe + str;
  }, '');
}

/** Mark HTML as trusted. The name is a warning, like React's dangerouslySetInnerHTML. */
export function raw(value) {
  return { __trustedHtml: true, value: String(value) };
}
