#!/usr/bin/env node
'use strict';
/*
 * dnsward - audit the DNS health of a domain.
 * Checks A/AAAA, NS count and diversity, SOA timer sanity (RFC 1912), CAA,
 * apex CNAME misconfiguration, TTL sanity, and DNSSEC. Scored, with fixes.
 * Zero dependencies. Zero AI. Reads live DNS, so results are deterministic.
 */
const dnsp = require('dns').promises;
const dns = require('dns');
const dgram = require('dgram');

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const C = (c) => (s) => (useColor ? `\x1b[${c}m${s}\x1b[0m` : String(s));
const bold = C('1'), dim = C('2'), red = C('31'), green = C('32'), yellow = C('33'), cyan = C('36');

// ---------- pure helpers (unit-tested) ----------
// registrable-ish parent: last two labels (good enough for diversity signal)
function baseZone(host) {
  const p = host.replace(/\.$/, '').toLowerCase().split('.');
  return p.slice(-2).join('.');
}

function nsDiversity(nsList) {
  const zones = new Set(nsList.map(baseZone));
  return { count: nsList.length, distinctZones: zones.size };
}

// RFC 1912 timer guidance (seconds)
function soaSanity(soa) {
  if (!soa) return ['no SOA record'];
  const issues = [];
  const { refresh, retry, expire, minttl } = soa;
  if (refresh < 1200 || refresh > 43200) issues.push(`refresh ${refresh}s (recommend 1200-43200)`);
  if (retry < 180 || retry > 7200) issues.push(`retry ${retry}s (recommend 180-7200)`);
  if (retry >= refresh) issues.push('retry should be less than refresh');
  if (expire < 1209600 || expire > 2419200) issues.push(`expire ${expire}s (recommend 1209600-2419200)`);
  if (minttl < 300 || minttl > 86400) issues.push(`minimum ${minttl}s (recommend 300-86400)`);
  return issues;
}

function ttlSanity(ttl) {
  if (ttl == null) return null;
  if (ttl < 30) return `very low (${ttl}s) - fragile under DNS load`;
  if (ttl > 604800) return `very high (${ttl}s) - slow to change`;
  return null;
}

function gradeFromScore(score) {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

function buildChecks(f) {
  const checks = [];
  const add = (id, title, status, points, max, detail, fix) =>
    checks.push({ id, title, status, points, max, detail, fix });

  // apex address
  if (f.apexA.length || f.apexAAAA.length) {
    const parts = [];
    if (f.apexA.length) parts.push(f.apexA.slice(0, 2).join(', '));
    if (f.apexAAAA.length) parts.push(f.apexAAAA.length + ' AAAA');
    add('address', 'Apex address', 'pass', 20, 20, parts.join(' / '));
  } else {
    add('address', 'Apex address', 'fail', 0, 20, 'no A or AAAA record',
      'Publish an A (or AAAA) record so the domain resolves.');
  }

  // apex CNAME misconfiguration
  if (f.apexCname) add('apex-cname', 'Apex is not a CNAME', 'fail', 0, 5,
    `apex points to CNAME ${f.apexCname}`,
    'A CNAME at the zone apex is invalid and breaks NS, SOA and MX. Use A/AAAA or your provider\'s ALIAS/flattening.');
  else add('apex-cname', 'Apex is not a CNAME', 'pass', 5, 5, 'ok');

  // www
  if (f.wwwA.length || f.wwwCname) add('www', 'www resolves', 'pass', 10, 10, f.wwwCname || f.wwwA.slice(0, 1).join(', '));
  else add('www', 'www resolves', 'warn', 0, 10, 'www does not resolve',
    'Add a www record (CNAME to the apex is common) if you serve a website.');

  // NS count
  if (f.ns.length >= 2) add('ns', 'Nameservers', 'pass', 20, 20, `${f.ns.length}: ` + f.ns.slice(0, 3).join(', '));
  else add('ns', 'Nameservers', 'fail', 0, 20, `${f.ns.length} (need at least 2)`,
    'Use at least two nameservers. One is a single point of failure.');

  // NS diversity
  const div = nsDiversity(f.ns);
  if (div.distinctZones >= 2) add('ns-div', 'Nameserver diversity', 'pass', 5, 5, `${div.distinctZones} distinct zones`);
  else add('ns-div', 'Nameserver diversity', 'warn', 0, 5, 'all nameservers share one zone',
    'Spread nameservers across providers or networks for resilience.');

  // SOA
  if (!f.soa) {
    add('soa', 'SOA record', 'fail', 0, 20, 'no SOA',
      'The zone must have a SOA record.');
  } else {
    add('soa', 'SOA record', 'pass', 10, 20, `serial ${f.soa.serial}`);
    const issues = soaSanity(f.soa);
    if (!issues.length) add('soa-timers', 'SOA timers', 'pass', 10, 10, 'within RFC 1912 ranges');
    else add('soa-timers', 'SOA timers', 'warn', 4, 10, issues.join('; '),
      'Adjust the SOA timers toward the recommended ranges.');
  }

  // CAA
  if (f.caa.length) add('caa', 'CAA records', 'pass', 10, 10,
    f.caa.map((c) => c.issue || c.issuewild || c.iodef).filter(Boolean).slice(0, 2).join(', '));
  else add('caa', 'CAA records', 'warn', 0, 10, 'none',
    'Add a CAA record to control which CAs may issue certificates for the domain.');

  // TTL
  const ttlIssue = ttlSanity(f.apexTtl);
  if (f.apexTtl == null) add('ttl', 'Apex TTL', 'info', 5, 5, 'unknown');
  else if (!ttlIssue) add('ttl', 'Apex TTL', 'pass', 5, 5, `${f.apexTtl}s`);
  else add('ttl', 'Apex TTL', 'warn', 2, 5, ttlIssue,
    'Tune the apex record TTL to a value between about 300s and 1 day.');

  // DNSSEC (bonus, best-effort)
  if (f.dnssec === true) add('dnssec', 'DNSSEC', 'pass', 10, 10, 'signed (DNSKEY present)');
  else if (f.dnssec === false) add('dnssec', 'DNSSEC', 'info', 0, 10, 'not signed',
    'Optional but recommended. Enable DNSSEC at your registrar and DNS host.');
  else add('dnssec', 'DNSSEC', 'info', 5, 10, 'not checked');

  const score = checks.reduce((a, c) => a + c.points, 0);
  const max = checks.reduce((a, c) => a + c.max, 0);
  const pct = Math.round((score / max) * 100);
  return { checks, score: pct, grade: gradeFromScore(pct) };
}

// ---------- network ----------
function makeResolver(timeoutMs) {
  const T = (p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), timeoutMs))]);
  const safe = (fn) => async (...a) => { try { return await T(fn(...a)); } catch { return null; } };
  return {
    a4ttl: async (n) => (await safe(dnsp.resolve4)(n, { ttl: true })) || [],
    a6: async (n) => (await safe(dnsp.resolve6)(n)) || [],
    ns: async (n) => (await safe(dnsp.resolveNs)(n)) || [],
    soa: async (n) => (await safe(dnsp.resolveSoa)(n)) || null,
    caa: async (n) => (await safe(dnsp.resolveCaa)(n)) || [],
    cname: async (n) => (await safe(dnsp.resolveCname)(n)) || null,
  };
}

function firstIpv4Server() {
  const servers = dns.getServers().map((s) => s.replace(/%.*$/, '').replace(/^\[|\]$/g, ''));
  return servers.find((s) => /^\d+\.\d+\.\d+\.\d+$/.test(s)) || null;
}

// Minimal DNSKEY query: true if signed, false if not, null if unknown.
function queryDnssec(domain, timeout = 3000) {
  return new Promise((resolve) => {
    const server = firstIpv4Server();
    if (!server) return resolve(null);
    try {
      const q = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
      for (const label of domain.split('.').filter(Boolean)) {
        q.push(label.length);
        for (const b of Buffer.from(label)) q.push(b);
      }
      q.push(0x00, 0x00, 0x30, 0x00, 0x01); // QTYPE 48 (DNSKEY), QCLASS IN
      const sock = dgram.createSocket('udp4');
      let done = false;
      const finish = (v) => { if (done) return; done = true; try { sock.close(); } catch {} resolve(v); };
      const timer = setTimeout(() => finish(null), timeout);
      sock.on('message', (resp) => {
        clearTimeout(timer);
        if (resp.length < 12) return finish(null);
        const rcode = resp[3] & 0x0f;
        const ancount = (resp[6] << 8) | resp[7];
        finish(rcode === 0 ? ancount > 0 : null);
      });
      sock.on('error', () => { clearTimeout(timer); finish(null); });
      sock.send(Buffer.from(q), 53, server, (err) => { if (err) { clearTimeout(timer); finish(null); } });
    } catch { resolve(null); }
  });
}

async function audit(domain, opts = {}) {
  const r = opts.resolver || makeResolver(opts.timeout || 5000);
  const [apexA, apexAAAA, ns, soa, caa, apexCname, wwwAraw, wwwCname] = await Promise.all([
    r.a4ttl(domain), r.a6(domain), r.ns(domain), r.soa(domain), r.caa(domain),
    r.cname(domain), r.a4ttl(`www.${domain}`), r.cname(`www.${domain}`),
  ]);
  const dnssec = opts.dnssec !== undefined ? opts.dnssec
    : (opts.resolver ? null : await queryDnssec(domain, opts.timeout || 5000));
  const f = {
    domain,
    apexA: apexA.map((x) => x.address || x),
    apexAAAA: apexAAAA.map((x) => x.address || x),
    apexTtl: apexA.length && apexA[0].ttl != null ? apexA[0].ttl : null,
    ns: (ns || []).map((x) => String(x)),
    soa: soa ? { serial: soa.serial, refresh: soa.refresh, retry: soa.retry, expire: soa.expire, minttl: soa.minttl, nsname: soa.nsname } : null,
    caa: caa || [],
    apexCname: Array.isArray(apexCname) ? apexCname[0] : apexCname,
    wwwA: wwwAraw.map((x) => x.address || x),
    wwwCname: Array.isArray(wwwCname) ? wwwCname[0] : wwwCname,
    dnssec,
  };
  return { domain, ...buildChecks(f), facts: f };
}

// ---------- rendering ----------
const MARK = { pass: green('✓'), warn: yellow('!'), fail: red('✗'), info: dim('·') };
function gradeColor(grade) {
  if (grade === 'A' || grade === 'B') return green;
  if (grade === 'C' || grade === 'D') return yellow;
  return red;
}

function renderReport(r) {
  const L = [];
  const gc = gradeColor(r.grade);
  L.push('');
  L.push(`  ${bold(cyan('● dnsward'))}  ${bold(r.domain)}`);
  L.push(`  ${dim('─'.repeat(48))}`);
  L.push(`  grade ${gc(bold(r.grade))}   score ${bold(r.score)}/100`);
  L.push('');
  for (const c of r.checks) {
    L.push(`  ${MARK[c.status]} ${bold(c.title.padEnd(22))} ${dim(c.detail || '')}`);
    if (c.fix && c.status !== 'pass' && c.status !== 'info')
      L.push(`      ${yellow('fix:')} ${dim(c.fix)}`);
  }
  L.push('');
  return L.join('\n');
}

// ---------- CLI ----------
const HELP = `
dnsward - audit the DNS health of a domain.

Usage:
  dnsward <domain> [options]

Options:
  --timeout <ms>  DNS query timeout (default 5000)
  --json          Output JSON
  --quiet, -q     No output, exit code only (0 = grade A/B, 1 = C or worse)
  -h, --help      Show help
  -v, --version   Show version

Checks: A/AAAA, NS count and diversity, SOA timers (RFC 1912), CAA,
apex CNAME, TTL sanity, DNSSEC.

Examples:
  dnsward example.com
  dnsward example.com --json | jq '.grade'
`;

function parseArgs(argv) {
  const o = { domain: null, timeout: 5000, json: false, quiet: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--timeout') o.timeout = Number(argv[++i]);
    else if (a === '--json') o.json = true;
    else if (a === '--quiet' || a === '-q') o.quiet = true;
    else if (a === '-h' || a === '--help') o.help = true;
    else if (a === '-v' || a === '--version') o.version = true;
    else if (!a.startsWith('-')) o.domain = a.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  }
  return o;
}

async function main() {
  const o = parseArgs(process.argv.slice(2));
  if (o.help) { process.stdout.write(HELP); return; }
  if (o.version) { process.stdout.write(require('../package.json').version + '\n'); return; }
  if (!o.domain) { process.stderr.write(red('dnsward: provide a domain\n')); process.exit(1); }

  const r = await audit(o.domain, { timeout: o.timeout });
  if (o.json) process.stdout.write(JSON.stringify(r, null, 2) + '\n');
  else if (!o.quiet) process.stdout.write(renderReport(r));
  process.exit(['A', 'B'].includes(r.grade) ? 0 : 1);
}

if (require.main === module) main();

module.exports = {
  baseZone, nsDiversity, soaSanity, ttlSanity, gradeFromScore, buildChecks, audit, parseArgs,
};
