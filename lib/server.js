'use strict';
/*
 * domainward - one HTTP API over the mailward and dnsward audit engines.
 * Built on Node's built-in http. No third-party runtime code. No AI.
 */
const http = require('http');

// ---------- helpers (unit-tested) ----------
function validateDomain(input) {
  if (!input) return null;
  let d = String(input).trim().toLowerCase()
    .replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/\.$/, '');
  if (d.length > 253) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(d)) return null;          // no bare IPv4
  if (d === 'localhost' || d.endsWith('.local')) return null;   // no local names
  if (!/^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(d)) return null;
  return d;
}

function gradeFromScore(score) {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

function combine(domain, mail, dns) {
  const score = Math.round((mail.score + dns.score) / 2);
  return {
    domain,
    overall: { score, grade: gradeFromScore(score) },
    mail: { score: mail.score, grade: mail.grade, checks: mail.checks },
    dns: { score: dns.score, grade: dns.grade, checks: dns.checks },
  };
}

class TtlCache {
  constructor(ttlMs, max = 500, now = Date.now) {
    this.ttl = ttlMs; this.max = max; this.now = now; this.m = new Map();
  }
  get(k) {
    const e = this.m.get(k);
    if (!e) return null;
    if (e.exp <= this.now()) { this.m.delete(k); return null; }
    return e.v;
  }
  set(k, v) {
    if (this.m.size >= this.max) this.m.delete(this.m.keys().next().value);
    this.m.set(k, { v, exp: this.now() + this.ttl });
  }
}

class RateLimiter {
  constructor(limit, windowMs, now = Date.now) {
    this.limit = limit; this.window = windowMs; this.now = now; this.hits = new Map();
  }
  allow(ip) {
    const t = this.now();
    let e = this.hits.get(ip);
    if (!e || t > e.reset) { e = { count: 0, reset: t + this.window }; this.hits.set(ip, e); }
    e.count += 1;
    return { ok: e.count <= this.limit, remaining: Math.max(0, this.limit - e.count), reset: e.reset };
  }
}

function withTimeout(promise, ms, label) {
  return Promise.race([
    promise,
    new Promise((_, rej) => setTimeout(() => rej(new Error(label || 'timeout')), ms)),
  ]);
}

// ---------- app ----------
const LANDING = (version) => `<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>domainward</title>
<style>body{font:15px/1.6 ui-monospace,Menlo,Consolas,monospace;max-width:720px;margin:40px auto;padding:0 16px;color:#c9d1d9;background:#0d1117}
a{color:#58a6ff}code{background:#161b22;padding:2px 6px;border-radius:6px}h1{color:#39c5cf}
.e{margin:10px 0}</style></head><body>
<h1>domainward ${version}</h1>
<p>One API over the mailward and dnsward audit engines. Zero AI, deterministic, reads live DNS.</p>
<div class="e"><code>GET /v1/audit/{domain}</code> combined mail + dns report</div>
<div class="e"><code>GET /v1/audit/mail/{domain}</code> email authentication (MX, SPF, DKIM, DMARC)</div>
<div class="e"><code>GET /v1/audit/dns/{domain}</code> DNS health (NS, SOA, CAA, TTL, DNSSEC)</div>
<div class="e"><code>GET /health</code> liveness</div>
<p>Example: <a href="/v1/audit/cloudflare.com">/v1/audit/cloudflare.com</a></p>
</body></html>`;

function createApp(deps = {}) {
  const mailAudit = deps.mailAudit || require('./mailward.js').audit;
  const dnsAudit = deps.dnsAudit || require('./dnsward.js').audit;
  const cache = new TtlCache(deps.cacheTtl != null ? deps.cacheTtl : 300000, 500, deps.now);
  const limiter = new RateLimiter(deps.rateLimit != null ? deps.rateLimit : 60, deps.rateWindow != null ? deps.rateWindow : 60000, deps.now);
  const auditTimeout = deps.timeout != null ? deps.timeout : 6000;
  const version = deps.version || 'v1';
  const log = deps.log === false ? () => {} : (deps.log || ((m) => process.stdout.write(m + '\n')));

  function send(res, status, body, headers = {}) {
    const isJson = typeof body !== 'string';
    res.writeHead(status, {
      'content-type': isJson ? 'application/json' : 'text/html; charset=utf-8',
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET, OPTIONS',
      ...headers,
    });
    res.end(isJson ? JSON.stringify(body, null, 2) : body);
  }

  async function runAudit(kind, domain) {
    const key = kind + ':' + domain;
    const hit = cache.get(key);
    if (hit) return { data: hit, cached: true };
    let data;
    if (kind === 'mail') data = await withTimeout(mailAudit(domain, { timeout: auditTimeout }), auditTimeout * 2, 'audit timeout');
    else if (kind === 'dns') data = await withTimeout(dnsAudit(domain, { timeout: auditTimeout }), auditTimeout * 2, 'audit timeout');
    else {
      const [mail, dns] = await Promise.all([
        withTimeout(mailAudit(domain, { timeout: auditTimeout }), auditTimeout * 2, 'audit timeout'),
        withTimeout(dnsAudit(domain, { timeout: auditTimeout }), auditTimeout * 2, 'audit timeout'),
      ]);
      data = combine(domain, mail, dns);
    }
    cache.set(key, data);
    return { data, cached: false };
  }

  const server = http.createServer(async (req, res) => {
    const start = Date.now();
    const u = new URL(req.url, 'http://localhost');
    const path = u.pathname.replace(/\/+$/, '') || '/';
    const done = (status) => log(`${req.method} ${u.pathname} ${status} ${Date.now() - start}ms`);

    if (req.method === 'OPTIONS') { send(res, 204, ''); return done(204); }
    if (req.method !== 'GET') { send(res, 405, { error: 'method not allowed' }); return done(405); }

    if (path === '/') { send(res, 200, LANDING(version)); return done(200); }
    if (path === '/health') { send(res, 200, { status: 'ok', version, uptime: Math.round(process.uptime()) }); return done(200); }

    // rate limit
    const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || (req.socket.remoteAddress || 'unknown');
    const rl = limiter.allow(ip);
    if (!rl.ok) {
      send(res, 429, { error: 'rate limit exceeded' }, { 'retry-after': Math.ceil((rl.reset - Date.now()) / 1000) });
      return done(429);
    }

    // routes: /v1/audit/{domain} | /v1/audit/mail/{domain} | /v1/audit/dns/{domain}
    const m = path.match(/^\/v1\/audit(?:\/(mail|dns))?\/(.+)$/);
    const domainParam = (m && m[2]) || u.searchParams.get('domain');
    const kind = (m && m[1]) || (u.searchParams.get('domain') ? 'all' : null);
    if (!m && !u.searchParams.get('domain')) { send(res, 404, { error: 'not found' }); return done(404); }

    const domain = validateDomain(domainParam);
    if (!domain) { send(res, 400, { error: 'invalid domain' }); return done(400); }

    try {
      const { data, cached } = await runAudit(kind || 'all', domain);
      send(res, 200, data, {
        'x-cache': cached ? 'HIT' : 'MISS',
        'x-ratelimit-remaining': String(rl.remaining),
        'cache-control': 'public, max-age=60',
      });
      done(200);
    } catch (e) {
      const status = /timeout/.test(e.message) ? 504 : 500;
      send(res, status, { error: status === 504 ? 'audit timed out' : 'internal error' });
      done(status);
    }
  });

  return server;
}

module.exports = { createApp, validateDomain, gradeFromScore, combine, TtlCache, RateLimiter };
