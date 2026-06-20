'use strict';
const assert = require('assert');
const http = require('http');
const { createApp, validateDomain, gradeFromScore, combine, TtlCache, RateLimiter } = require('../lib/server.js');

let passed = 0;
const queue = [];
function test(name, fn) { queue.push({ name, fn }); }
async function run() {
  for (const { name, fn } of queue) {
    try { await fn(); passed++; console.log('  \x1b[32m✓\x1b[0m ' + name); }
    catch (e) { console.error('  \x1b[31m✗\x1b[0m ' + name + '\n    ' + e.message); process.exitCode = 1; }
  }
  console.log(`\n  ${passed} passed\n`);
}

// tiny GET helper
function get(port, path) {
  return new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port, path }, (res) => {
      let body = '';
      res.on('data', (d) => (body += d));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    }).on('error', reject);
  });
}

test('validateDomain accepts real domains and rejects junk', () => {
  assert.strictEqual(validateDomain('Example.COM'), 'example.com');
  assert.strictEqual(validateDomain('https://sub.example.co.uk/path'), 'sub.example.co.uk');
  assert.strictEqual(validateDomain('1.2.3.4'), null);
  assert.strictEqual(validateDomain('localhost'), null);
  assert.strictEqual(validateDomain('no spaces here'), null);
  assert.strictEqual(validateDomain(''), null);
});

test('gradeFromScore and combine average the two reports', () => {
  assert.strictEqual(gradeFromScore(85), 'B');
  const c = combine('x.com', { score: 100, grade: 'A', checks: [] }, { score: 80, grade: 'B', checks: [] });
  assert.strictEqual(c.overall.score, 90);
  assert.strictEqual(c.overall.grade, 'A');
});

test('TtlCache expires entries by its clock', () => {
  let t = 1000;
  const cache = new TtlCache(100, 10, () => t);
  cache.set('k', 'v');
  assert.strictEqual(cache.get('k'), 'v');
  t = 1101;
  assert.strictEqual(cache.get('k'), null);
});

test('RateLimiter blocks past the limit and resets', () => {
  let t = 0;
  const rl = new RateLimiter(2, 1000, () => t);
  assert.strictEqual(rl.allow('a').ok, true);
  assert.strictEqual(rl.allow('a').ok, true);
  assert.strictEqual(rl.allow('a').ok, false);
  t = 1001;
  assert.strictEqual(rl.allow('a').ok, true);
});

// integration with injected fake audits (no network)
const fakeMail = async (d) => ({ score: 90, grade: 'A', checks: [{ id: 'spf', status: 'pass' }], domain: d });
const fakeDns = async (d) => ({ score: 80, grade: 'B', checks: [{ id: 'ns', status: 'pass' }], domain: d });

function startApp(extra = {}) {
  const app = createApp({ mailAudit: fakeMail, dnsAudit: fakeDns, log: false, ...extra });
  return new Promise((resolve) => app.listen(0, () => resolve({ app, port: app.address().port })));
}

test('GET /health returns ok', async () => {
  const { app, port } = await startApp();
  const r = await get(port, '/health');
  assert.strictEqual(r.status, 200);
  assert.strictEqual(JSON.parse(r.body).status, 'ok');
  app.close();
});

test('GET /v1/audit/{domain} returns a combined report', async () => {
  const { app, port } = await startApp();
  const r = await get(port, '/v1/audit/example.com');
  assert.strictEqual(r.status, 200);
  const j = JSON.parse(r.body);
  assert.strictEqual(j.overall.score, 85);
  assert.ok(j.mail && j.dns);
  assert.strictEqual(r.headers['x-cache'], 'MISS');
  app.close();
});

test('second identical request is served from cache', async () => {
  const { app, port } = await startApp();
  await get(port, '/v1/audit/example.com');
  const r2 = await get(port, '/v1/audit/example.com');
  assert.strictEqual(r2.headers['x-cache'], 'HIT');
  app.close();
});

test('mail and dns sub-routes work', async () => {
  const { app, port } = await startApp();
  const mail = await get(port, '/v1/audit/mail/example.com');
  const dns = await get(port, '/v1/audit/dns/example.com');
  assert.strictEqual(JSON.parse(mail.body).grade, 'A');
  assert.strictEqual(JSON.parse(dns.body).grade, 'B');
  app.close();
});

test('invalid domain returns 400', async () => {
  const { app, port } = await startApp();
  const r = await get(port, '/v1/audit/1.2.3.4');
  assert.strictEqual(r.status, 400);
  app.close();
});

test('unknown route returns 404', async () => {
  const { app, port } = await startApp();
  const r = await get(port, '/nope');
  assert.strictEqual(r.status, 404);
  app.close();
});

test('rate limit returns 429 past the cap', async () => {
  const { app, port } = await startApp({ rateLimit: 2 });
  await get(port, '/v1/audit/a.com');
  await get(port, '/v1/audit/b.com');
  const third = await get(port, '/v1/audit/c.com');
  assert.strictEqual(third.status, 429);
  app.close();
});

run();
