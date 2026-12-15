// Tests for the SafeScan API server (API/server.js). Run: npm test
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { server } = require('../API/server.js');
const engine = require('../index.js');

let base, port;
test.before(() => new Promise((r) => server.listen(0, '127.0.0.1', () => { port = server.address().port; base = `http://127.0.0.1:${port}`; r(); })));
test.after(() => new Promise((r) => server.close(r)));

const get = (p, headers = {}) => fetch(base + p, { headers });
const post = (body, headers = {}) => fetch(base + '/api/scan', { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body) });

test('health and rules answer', async () => {
  const h = await (await get('/api/health')).json();
  assert.equal(h.ok, true);
  assert.equal(h.rules, engine.ALL_RULES.length);
  const rules = await (await get('/api/rules')).json();
  assert.ok(rules.some((r) => r.id === 'service-token'));
});

test('scan gives the same result as the in-browser scanner', async () => {
  const r = await post({ files: engine.SAMPLE_FILES });
  assert.equal(r.status, 200);
  const data = await r.json();
  const local = engine.scanAll(engine.SAMPLE_FILES);
  assert.equal(data.score, engine.scoreResults(local));
  assert.deepEqual(data.counts, engine.countBySeverity(local));
  assert.equal(JSON.stringify(data).includes('51Hq8ZtR2mXv4Kp9LbN3cWy7'), false, 'secret leaked in API answer');
});

test('bad input is refused with a clear message', async () => {
  assert.equal((await post('not json')).status, 400);
  assert.equal((await post({ files: [] })).status, 400);
  assert.equal((await post({ files: [{ name: 'a.js' }] })).status, 400);
  assert.equal((await post({ files: [{ name: 'a.js', text: 'x', lang: 'cobol' }] })).status, 400);
  assert.equal((await fetch(base + '/api/scan', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: 'x' })).status, 415);
  assert.equal((await get('/api/scan')).status, 405);
});

test('other websites cannot use the API', async () => {
  assert.equal((await post({ files: [{ name: 'a.js', text: 'x' }] }, { Origin: 'https://evil.example' })).status, 403);
  assert.equal((await post({ files: [{ name: 'a.js', text: 'x' }] }, { 'Sec-Fetch-Site': 'cross-site' })).status, 403);
});

test('website files are served, secrets and server code are not', async () => {
  for (const p of ['/', '/index.js', '/index.css', '/CyberSecurity%20/index.html']) assert.equal((await get(p)).status, 200, p);
  for (const p of ['/API/.env', '/API/.env.example', '/API/server.js', '/.gitignore', '/package.json', '/tests/api.test.js', '/CyberSecurity%20/code/server.js', '/%2e%2e/%2e%2e/etc/hosts'])
    assert.equal((await get(p)).status, 404, p);
  const r = await get('/');
  assert.match(r.headers.get('content-security-policy'), /connect-src 'self'/);
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
});
