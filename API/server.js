/* =====================================================================
   SafeScan API: a small local server for the website.
   Start it:   npm start          (or: node API/server.js)
   Then open:  http://localhost:8080

   What it does
   - Serves the SafeScan website (index.html, index.css, index.js and the
     CyberSecurity page).
   - GET  /api/health  → is the API running? which version? how many rules?
   - GET  /api/rules   → every security check SafeScan knows about.
   - POST /api/scan    → send code, get back the security report (JSON).

   Privacy and safety
   - It listens on 127.0.0.1 only, so nobody else on the network can reach
     it: your code never leaves your computer.
   - It never saves or logs the code it receives: only "N files, X ms".
   - It needs no keys and no installs (Node.js 18 or newer).
   - Security headers, Host + Origin checks, size limits and a rate limit
     stop other websites from using it.
   ===================================================================== */
'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const engine = require('../index.js'); // the same scanner the website uses

const HOST = '127.0.0.1';
const PORT = Number(process.env.PORT) || 8080;
const ROOT = path.resolve(__dirname, '..');
const VERSION = '1.0.0';
const MAX_BODY = 40 * 1024 * 1024; // 40 MB of JSON in total
const LANGS = new Set(['html', 'js', 'css', 'php', 'py', 'swift', 'kotlin', 'java', 'c', 'objc', 'csharp', 'go', 'rust', 'dart', 'ruby', 'shell', 'sql', 'xml', 'config', 'env', 'text']);

/* ---------- static files: only these types, never secrets or server code ---------- */
const TYPES = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8', '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon',
};
// Folders and files the website does not need: the API's own code (and its .env), tests, notes…
const BLOCKED = /(^|\/)(\.[^/]*|API|tests|node_modules|code|research_notes|package(-lock)?\.json)(\/|$)/i;

// The page may talk only to this server (connect-src 'self'), nothing on the internet.
const PAGE_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self' data:; " +
  "connect-src 'self'; form-action 'none'; base-uri 'none'; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; " +
  "worker-src 'none'; manifest-src 'none'; media-src 'none'";

function baseHeaders(type) {
  return {
    'Content-Type': type,
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    'Content-Security-Policy': PAGE_CSP,
  };
}

function sendJson(res, status, data, extra = {}) {
  res.writeHead(status, { ...baseHeaders('application/json; charset=utf-8'), 'Cache-Control': 'no-store', ...extra });
  res.end(JSON.stringify(data));
}

function serveStatic(req, res, pathname) {
  let rel;
  try { rel = decodeURIComponent(pathname); } catch { return sendJson(res, 400, { error: 'Bad path' }); }
  if (rel.endsWith('/')) rel += 'index.html';
  rel = rel.replace(/^\/+/, '');
  const type = TYPES[path.extname(rel).toLowerCase()];
  const file = path.resolve(ROOT, rel);
  // Stay inside the project folder, only known file types, never blocked folders.
  if (!type || rel.includes('\0') || !file.startsWith(ROOT + path.sep) || BLOCKED.test(rel)) {
    return sendJson(res, 404, { error: 'Not found' });
  }
  fs.realpath(file, (err, real) => {
    if (err || !real.startsWith(ROOT + path.sep)) return sendJson(res, 404, { error: 'Not found' }); // no symlink escapes
    fs.readFile(real, (err2, data) => {
      if (err2) return sendJson(res, 404, { error: 'Not found' });
      res.writeHead(200, { ...baseHeaders(type), 'Cache-Control': 'no-cache' });
      res.end(req.method === 'HEAD' ? undefined : data);
    });
  });
}

/* ---------- protection against other websites and floods ---------- */
function hostAllowed(req) {
  // Blocks "DNS rebinding": a web page pretending to be localhost.
  const port = req.socket.localPort;
  return [`localhost:${port}`, `127.0.0.1:${port}`].includes(String(req.headers.host || '').toLowerCase());
}

function sameOrigin(req) {
  const origin = req.headers.origin;
  if (origin && origin !== `http://${req.headers.host}`) return false;
  const site = req.headers['sec-fetch-site'];
  return !site || site === 'same-origin' || site === 'none';
}

const hits = new Map();
function rateLimited(ip, limit = 60, windowMs = 60_000) {
  const now = Date.now();
  const h = hits.get(ip);
  if (!h || now - h.start > windowMs) { hits.set(ip, { start: now, n: 1 }); return false; }
  return ++h.n > limit;
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    if (!/^application\/json\b/i.test(req.headers['content-type'] || '')) return reject(Object.assign(new Error('Send JSON (Content-Type: application/json)'), { status: 415 }));
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error('Too much code in one scan (limit 40 MB)'), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { reject(Object.assign(new Error('That is not valid JSON'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}

/* ---------- the scan ---------- */
function bad(message) { return Object.assign(new Error(message), { status: 400 }); }

function validateScanBody(body) {
  if (!body || !Array.isArray(body.files) || !body.files.length) throw bad('Send { "files": [ { "name": "index.html", "text": "..." } ] }');
  if (body.files.length > engine.MAX_FILES) throw bad(`At most ${engine.MAX_FILES} files per scan`);
  const files = body.files.map((f, i) => {
    if (!f || typeof f.name !== 'string' || typeof f.text !== 'string') throw bad(`files[${i}] needs a "name" and a "text" string`);
    if (!f.name || f.name.length > 1000) throw bad(`files[${i}].name is empty or too long`);
    if (Buffer.byteLength(f.text) > engine.MAX_FILE_BYTES) throw bad(`${f.name} is over 2 MB`);
    if (f.lang !== undefined && !LANGS.has(f.lang)) throw bad(`files[${i}].lang "${String(f.lang).slice(0, 20)}" is not supported`);
    return { name: f.name, text: f.text, ...(f.lang ? { lang: f.lang } : {}) };
  });
  const paths = Array.isArray(body.paths) ? body.paths.filter((p) => typeof p === 'string').slice(0, 20000) : files.map((f) => f.name);
  return { files, paths, pasted: body.pasted === true };
}

/** Run the scanner and turn the result into plain JSON (rules become their id + text). */
function scan({ files, paths, pasted }) {
  const results = engine.scanAll(files, paths, { pasted });
  const counts = engine.countBySeverity(results);
  const score = engine.scoreResults(results);
  const { grade, label } = engine.gradeFor(score, counts);
  return {
    score, grade, label, counts,
    files: results.map((r) => ({
      ...r,
      findings: r.findings.map(({ rule, ...f }) => ({ ...f, ruleId: rule.id, title: rule.title, why: rule.why, fix: rule.fix })),
    })),
  };
}

/* ---------- routes ---------- */
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  try {
    if (!hostAllowed(req)) return sendJson(res, 403, { error: 'Open SafeScan at http://localhost:' + req.socket.localPort });
    if (rateLimited(req.socket.remoteAddress || '?')) return sendJson(res, 429, { error: 'Too many requests, wait a minute' }, { 'Retry-After': '60' });

    if (url.pathname === '/api/health' && req.method === 'GET') {
      return sendJson(res, 200, { ok: true, name: 'SafeScan API', version: VERSION, rules: engine.ALL_RULES.length, maxFiles: engine.MAX_FILES });
    }
    if (url.pathname === '/api/rules' && req.method === 'GET') {
      return sendJson(res, 200, engine.ALL_RULES.map((r) => ({ id: r.id, severity: r.sev, title: r.title, why: r.why, fix: r.fix })));
    }
    if (url.pathname === '/api/scan') {
      if (req.method !== 'POST') return sendJson(res, 405, { error: 'Use POST' }, { Allow: 'POST' });
      if (!sameOrigin(req)) return sendJson(res, 403, { error: 'Only the SafeScan page can use this API' });
      const input = validateScanBody(await readJson(req));
      const started = Date.now();
      const report = scan(input);
      const ms = Date.now() - started;
      console.log(`scan: ${input.files.length} file(s) in ${ms} ms`); // never the code itself
      return sendJson(res, 200, { engine: 'SafeScan API ' + VERSION, ms, ...report });
    }
    if (url.pathname.startsWith('/api/')) return sendJson(res, 404, { error: 'Unknown API route' });
    if (req.method !== 'GET' && req.method !== 'HEAD') return sendJson(res, 405, { error: 'Method not allowed' });
    return serveStatic(req, res, url.pathname);
  } catch (err) {
    const status = err.status || 500;
    if (status === 500) console.error('error:', err.message);
    if (!res.headersSent) sendJson(res, status, { error: status === 500 ? 'Something went wrong' : err.message });
  }
});

server.headersTimeout = 15_000;
server.requestTimeout = 60_000;
server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') console.error(`Port ${PORT} is already in use. Close the other server or run: PORT=8081 npm start`);
  else console.error(err.message);
  process.exit(1);
});

if (require.main === module) {
  server.listen(PORT, HOST, () => {
    console.log(`SafeScan API is running → open http://localhost:${PORT}`);
    console.log('Only this computer can reach it. Press Ctrl+C to stop.');
  });
}

module.exports = { server, scan, validateScanBody };
