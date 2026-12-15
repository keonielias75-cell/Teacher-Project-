/**
 * server.js: a tiny demo website that uses every lesson from the research notes.
 * Zero dependencies: just run   node server.js   and open http://localhost:3000
 *
 * Try it: sign up, log in, look at "Where you're logged in", then
 * "Log out everywhere". Try 15 wrong passwords to watch the rate limiter answer 429.
 */
import http from 'node:http';
import crypto from 'node:crypto';
import { AuthService } from './lib/authService.js';
import { createLogger } from './lib/safeLogger.js';
import { createNonce, securityHeaders, serializeCookie, parseCookies, createCsrf, isCrossSiteRequest, html } from './lib/webSecurity.js';
import { buildSecurityTxt } from './lib/disclosure.js';
import { minimize } from './lib/dataProtection.js';
import { RateLimiter } from './lib/rateLimiter.js';

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
// Secrets come from the environment. For the demo we make a random one at start-up.
const CSRF_SECRET = process.env.CSRF_SECRET || crypto.randomBytes(32).toString('hex');
const MAX_BODY = 10 * 1024; // 10 KB: nobody's login form is bigger

const log = createLogger({ service: 'demo' });
const auth = new AuthService({
  siteName: 'Security Lessons Demo',
  logger: log,
  notify: async (to, subject) => log.info('email_sent', { to, subject }), // demo: pretend to email
  onSpike: (info) => log.security('ALERT_failed_login_spike', info),
});
const csrf = createCsrf(CSRF_SECRET);
const apiLimiter = new RateLimiter({ limit: 120, windowMs: 60e3 }); // cheap global check first

/* ---------------- helpers ---------------- */
function send(res, status, body, { type = 'application/json; charset=utf-8', nonce = createNonce(), headers = {} } = {}) {
  res.writeHead(status, {
    ...securityHeaders({ nonce, hsts: IS_PROD }),
    'Content-Type': type,
    'Cache-Control': 'no-store',
    ...headers,
  });
  res.end(typeof body === 'string' ? body : JSON.stringify(body));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    if (!/^application\/json\b/.test(req.headers['content-type'] || '')) return reject(Object.assign(new Error('JSON only'), { status: 415 }));
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error('Too large'), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); }
      catch { reject(Object.assign(new Error('Bad JSON'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}

const cookie = (name, value, maxAgeSec) => serializeCookie(name, value, { maxAgeSec, secure: IS_PROD });

/* ---------------- the page ---------------- */
function page(nonce) {
  return html`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security Lessons Demo</title>
<style nonce="${nonce}">
  body{font-family:-apple-system,system-ui,sans-serif;background:#0b1020;color:#e8ecf8;max-width:720px;margin:40px auto;padding:0 20px;line-height:1.5}
  section{background:#151d38;border:1px solid #2a3563;border-radius:12px;padding:18px 20px;margin:16px 0}
  input{display:block;width:100%;box-sizing:border-box;margin:6px 0 10px;padding:9px;border-radius:8px;border:1px solid #2a3563;background:#0b1020;color:#e8ecf8}
  button{padding:9px 16px;border-radius:8px;border:0;background:#3ddc97;color:#0b1020;font-weight:700;cursor:pointer;margin-right:6px}
  #out{white-space:pre-wrap;font-family:ui-monospace,monospace;font-size:.85rem;color:#9aa5c7}
  small{color:#9aa5c7}
</style></head><body>
<h1>🛡️ Security Lessons Demo</h1>
<p><small>Every button here uses code built from the CyberSecurity research: Argon2id hashing, NIST password rules, generic error messages, rate limiting, CSRF tokens, strict CSP and session management.</small></p>
<section>
  <h2>Sign up / Log in</h2>
  <input id="email" type="email" placeholder="Email" autocomplete="username">
  <input id="password" type="password" placeholder="Password (15+ characters)" autocomplete="current-password" maxlength="256">
  <input id="code" inputmode="numeric" placeholder="2FA code (only if asked)" autocomplete="one-time-code">
  <button id="signup">Sign up</button><button id="login">Log in</button><button id="forgot">Forgot password</button>
</section>
<section>
  <h2>Your account</h2>
  <button id="sessions">Where you're logged in</button><button id="everywhere">Log out everywhere</button><button id="logout">Log out</button>
</section>
<section><h2>Server says</h2><div id="out">…</div></section>
<script nonce="${nonce}">
  let csrf = '';
  const out = document.getElementById('out');
  const val = (id) => document.getElementById(id).value;
  const show = (status, data) => { out.textContent = 'HTTP ' + status + '\\n' + JSON.stringify(data, null, 2); };
  async function getCsrf() { const r = await fetch('/api/csrf'); csrf = (await r.json()).csrf; }
  async function call(path, body) {
    if (!csrf) await getCsrf();
    const r = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify(body || {}) });
    show(r.status, await r.json());
  }
  document.getElementById('signup').addEventListener('click', () => call('/api/signup', { email: val('email'), password: val('password') }));
  document.getElementById('login').addEventListener('click', () => call('/api/login', { email: val('email'), password: val('password'), code: val('code') || undefined }));
  document.getElementById('forgot').addEventListener('click', () => call('/api/reset-request', { email: val('email') }));
  document.getElementById('everywhere').addEventListener('click', () => call('/api/logout-everywhere'));
  document.getElementById('logout').addEventListener('click', () => call('/api/logout'));
  document.getElementById('sessions').addEventListener('click', async () => { const r = await fetch('/api/sessions'); show(r.status, await r.json()); });
</script>
</body></html>`;
}

/* ---------------- routes ---------------- */
const server = http.createServer(async (req, res) => {
  const ip = req.socket.remoteAddress || 'unknown';
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const cookies = parseCookies(req.headers.cookie);

  try {
    // 1. Cheapest check first (Meta Sigma idea): global rate limit.
    const g = apiLimiter.hit(ip);
    if (!g.allowed) return send(res, 429, { error: 'Too many requests' }, { headers: { 'Retry-After': String(g.retryAfterSec) } });

    if (req.method === 'GET' && url.pathname === '/') {
      const nonce = createNonce();
      return send(res, 200, page(nonce), { type: 'text/html; charset=utf-8', nonce });
    }

    if (req.method === 'GET' && url.pathname === '/.well-known/security.txt') {
      const txt = buildSecurityTxt({
        contact: 'mailto:security@your-site.example',
        expires: new Date(Date.now() + 180 * 24 * 3600e3), // auto-renewing, unlike X's
        preferredLanguages: 'en',
      });
      return send(res, 200, txt, { type: 'text/plain; charset=utf-8' });
    }

    // CSRF token, bound to a random browser id cookie.
    if (req.method === 'GET' && url.pathname === '/api/csrf') {
      let bid = cookies.bid;
      const headers = {};
      if (!bid || !/^[\w-]{20,}$/.test(bid)) {
        bid = crypto.randomBytes(18).toString('base64url');
        headers['Set-Cookie'] = cookie('bid', bid, 24 * 3600);
      }
      return send(res, 200, { csrf: csrf.issue(bid) }, { headers });
    }

    if (req.method === 'GET' && url.pathname === '/api/sessions') {
      const s = auth.sessions.get(cookies.sid);
      if (!s) return send(res, 401, { error: 'Not logged in' });
      return send(res, 200, { you: s.userId, sessions: auth.sessions.list(s.userId) });
    }

    if (req.method === 'POST' && url.pathname.startsWith('/api/')) {
      // 2. CSRF: browser's Fetch-Metadata + signed token.
      if (isCrossSiteRequest(req.headers)) return send(res, 403, { error: 'Cross-site request blocked' });
      if (!cookies.bid || !csrf.verify(cookies.bid, req.headers['x-csrf-token'])) return send(res, 403, { error: 'Missing or bad CSRF token' });

      // 3. Only keep the fields we expect (data minimisation).
      const body = minimize(await readJson(req), ['email', 'password', 'code']);

      switch (url.pathname) {
        case '/api/signup': {
          const r = await auth.signup(body);
          return send(res, r.status, { message: r.message, problems: r.problems });
        }
        case '/api/login': {
          const r = await auth.login({ ...body, ip, userAgent: String(req.headers['user-agent'] || '').slice(0, 200) });
          const headers = {};
          if (r.retryAfterSec) headers['Retry-After'] = String(r.retryAfterSec);
          if (r.token) headers['Set-Cookie'] = cookie('sid', r.token, 30 * 24 * 3600);
          return send(res, r.status, { ok: r.ok, message: r.ok ? 'Logged in.' : r.message, needMfa: r.needMfa }, { headers });
        }
        case '/api/reset-request': {
          const r = await auth.requestPasswordReset(body.email, { ip });
          return send(res, r.status, { message: r.message });
        }
        case '/api/logout': {
          auth.logout(cookies.sid);
          return send(res, 200, { message: 'Logged out.' }, { headers: { 'Set-Cookie': cookie('sid', '', 0) } });
        }
        case '/api/logout-everywhere': {
          const s = auth.sessions.get(cookies.sid);
          if (!s) return send(res, 401, { error: 'Not logged in' });
          const n = auth.sessions.revokeAll(s.userId);
          log.security('logout_everywhere', { email: s.userId, sessions: n });
          return send(res, 200, { message: `Logged out of ${n} session(s).` }, { headers: { 'Set-Cookie': cookie('sid', '', 0) } });
        }
      }
    }
    return send(res, 404, { error: 'Not found' });
  } catch (err) {
    // OWASP A10 (Mishandling of Exceptional Conditions): fail safely, never leak stack traces.
    const status = err.status || 500;
    if (status === 500) log.error('unhandled', { error: err, path: url.pathname });
    if (!res.headersSent) send(res, status, { error: status === 500 ? 'Something went wrong.' : err.message });
  }
});

server.headersTimeout = 10_000; // slow-client protection
server.requestTimeout = 15_000;

server.listen(PORT, '127.0.0.1', () => {
  log.info('server_started', { url: `http://localhost:${PORT}` });
  console.log(`\n  Demo running → http://localhost:${PORT}\n`);
});
