#!/usr/bin/env node
'use strict';
/*
 * mailward - audit a domain's email authentication and deliverability.
 * Checks MX, SPF (with recursive lookup counting), DKIM, DMARC, MTA-STS, BIMI,
 * then scores the domain and lists concrete fixes.
 * Zero dependencies. Zero AI. Reads live DNS, so results are deterministic.
 */
const dnsp = require('dns').promises;

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const C = (c) => (s) => (useColor ? `\x1b[${c}m${s}\x1b[0m` : String(s));
const bold = C('1'), dim = C('2'), red = C('31'), green = C('32'), yellow = C('33'), cyan = C('36');

const COMMON_SELECTORS = [
  'default', 'google', 'selector1', 'selector2', 's1', 's2', 'k1', 'k2',
  'mail', 'dkim', 'smtp', 'mandrill', 'mte1', 'mxvault', 'zoho', 'fm1',
  'protonmail', 'pic', 'sig1',
];

// ---------- pure parsers (unit-tested) ----------
function findSpf(txtRecords) {
  const spf = txtRecords.filter((r) => /^v=spf1\b/i.test(r.trim()));
  return { record: spf[0] || null, count: spf.length };
}

function spfAll(record) {
  if (!record) return null;
  const m = record.match(/([-~?+])all\b/i);
  return m ? m[1] + 'all' : null;
}

// mechanisms in a single SPF string that each cost one DNS lookup
function spfLookupTerms(record) {
  if (!record) return [];
  const terms = [];
  for (const tok of record.trim().split(/\s+/)) {
    const t = tok.toLowerCase().replace(/^[+\-~?]/, '');
    if (t === 'a' || t === 'mx' || t === 'ptr' || t.startsWith('a:') ||
        t.startsWith('a/') || t.startsWith('mx:') || t.startsWith('mx/') ||
        t.startsWith('ptr:') || t.startsWith('exists:')) terms.push({ type: t.split(/[:/]/)[0], raw: tok });
    else if (t.startsWith('include:')) terms.push({ type: 'include', value: tok.slice(8), raw: tok });
    else if (t.startsWith('redirect=')) terms.push({ type: 'redirect', value: tok.slice(9), raw: tok });
  }
  return terms;
}

function parseDmarc(txtRecords) {
  const rec = txtRecords.find((r) => /^v=DMARC1\b/i.test(r.trim()));
  if (!rec) return { found: false, tags: {} };
  const tags = {};
  for (const part of rec.split(';')) {
    const [k, v] = part.split('=').map((s) => (s || '').trim());
    if (k) tags[k.toLowerCase()] = v;
  }
  return { found: true, record: rec, tags };
}

function isDkimRecord(r) {
  return /v=DKIM1/i.test(r) || /(^|;)\s*k=/i.test(r) || /(^|;)\s*p=[A-Za-z0-9]/i.test(r);
}

function gradeFromScore(score) {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

// Build the list of checks (pure: takes already-gathered DNS facts).
function buildChecks(g) {
  const checks = [];
  const add = (id, title, status, points, max, detail, fix) =>
    checks.push({ id, title, status, points, max, detail, fix });

  // MX
  if (g.mx.length) add('mx', 'MX records', 'pass', 15, 15,
    g.mx.map((m) => m.exchange).slice(0, 3).join(', '));
  else add('mx', 'MX records', 'fail', 0, 15, 'none found',
    'Add MX records so the domain can receive mail.');

  // SPF presence / uniqueness
  if (!g.spf.record) {
    add('spf', 'SPF record', 'fail', 0, 10, 'no v=spf1 record',
      'Publish a TXT record like "v=spf1 include:_spf.yourprovider.com -all".');
  } else if (g.spf.count > 1) {
    add('spf', 'SPF record', 'fail', 0, 10, `${g.spf.count} SPF records (only one is allowed)`,
      'Merge into a single v=spf1 TXT record. Multiple records cause a PermError.');
  } else {
    add('spf', 'SPF record', 'pass', 10, 10, g.spf.record);
    // all qualifier
    const all = spfAll(g.spf.record);
    if (all === '-all') add('spf-all', 'SPF enforcement', 'pass', 10, 10, '-all (strict)');
    else if (all === '~all') add('spf-all', 'SPF enforcement', 'warn', 7, 10, '~all (softfail)',
      'Move to -all once you are confident all senders are listed.');
    else if (all === '?all') add('spf-all', 'SPF enforcement', 'warn', 3, 10, '?all (neutral)',
      'Neutral does nothing useful. Use -all or ~all.');
    else if (all === '+all') add('spf-all', 'SPF enforcement', 'fail', 0, 10, '+all (allows anyone)',
      'Remove +all immediately. It lets anyone send as your domain.');
    else add('spf-all', 'SPF enforcement', 'warn', 3, 10, 'no all mechanism',
      'End the record with -all or ~all.');
    // lookups
    if (g.spfLookups <= 10) add('spf-lookups', 'SPF DNS lookups', 'pass', 5, 5, `${g.spfLookups} of 10`);
    else add('spf-lookups', 'SPF DNS lookups', 'fail', 0, 5, `${g.spfLookups} (over the limit of 10)`,
      'Reduce includes or use SPF flattening. Over 10 lookups is a PermError.');
  }

  // DKIM
  if (g.dkim.length) add('dkim', 'DKIM', 'pass', 15, 15,
    'selectors found: ' + g.dkim.join(', '));
  else add('dkim', 'DKIM', 'warn', 5, 15, 'no DKIM found at common selectors',
    'DKIM may use a custom selector. Pass --selector <name>, or set up DKIM with your provider.');

  // DMARC
  if (!g.dmarc.found) {
    add('dmarc', 'DMARC record', 'fail', 0, 10, 'no _dmarc record',
      'Publish "v=DMARC1; p=none; rua=mailto:dmarc@yourdomain" then tighten the policy.');
  } else {
    add('dmarc', 'DMARC record', 'pass', 10, 10, g.dmarc.record);
    const p = (g.dmarc.tags.p || 'none').toLowerCase();
    if (p === 'reject') add('dmarc-policy', 'DMARC policy', 'pass', 20, 20, 'p=reject (strongest)');
    else if (p === 'quarantine') add('dmarc-policy', 'DMARC policy', 'warn', 14, 20, 'p=quarantine',
      'Move to p=reject once your reports look clean.');
    else add('dmarc-policy', 'DMARC policy', 'warn', 4, 20, 'p=none (monitor only)',
      'p=none does not stop spoofing. Progress to quarantine, then reject.');
    if (g.dmarc.tags.rua) add('dmarc-rua', 'DMARC reporting', 'pass', 5, 5, g.dmarc.tags.rua);
    else add('dmarc-rua', 'DMARC reporting', 'warn', 0, 5, 'no rua address',
      'Add rua=mailto:... to receive aggregate reports.');
  }

  // bonuses
  if (g.mtaSts) add('mta-sts', 'MTA-STS', 'pass', 5, 5, 'policy published');
  else add('mta-sts', 'MTA-STS', 'info', 0, 5, 'not configured',
    'Optional. Enforces TLS for inbound mail.');
  if (g.bimi) add('bimi', 'BIMI', 'pass', 5, 5, 'record published');
  else add('bimi', 'BIMI', 'info', 0, 5, 'not configured',
    'Optional. Shows your logo in supporting inboxes (needs DMARC enforcement first).');

  const score = checks.reduce((a, c) => a + c.points, 0);
  const max = checks.reduce((a, c) => a + c.max, 0);
  const pct = Math.round((score / max) * 100);
  return { checks, score: pct, grade: gradeFromScore(pct) };
}

// ---------- network ----------
function makeResolver(timeoutMs) {
  const T = (p) => Promise.race([
    p, new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), timeoutMs)),
  ]);
  const safe = (fn) => async (n) => { try { return await T(fn(n)); } catch { return null; } };
  return {
    txt: async (n) => { const r = await safe(dnsp.resolveTxt)(n); return r ? r.map((a) => a.join('')) : []; },
    mx: async (n) => (await safe(dnsp.resolveMx)(n)) || [],
  };
}

async function countSpfLookups(domain, resolver, seen, depth) {
  if (depth > 10 || seen.has(domain)) return 0;
  seen.add(domain);
  const { record } = findSpf(await resolver.txt(domain));
  if (!record) return 0;
  let count = 0;
  for (const term of spfLookupTerms(record)) {
    count += 1;
    if ((term.type === 'include' || term.type === 'redirect') && term.value) {
      count += await countSpfLookups(term.value, resolver, seen, depth + 1);
    }
  }
  return count;
}

async function probeDkim(domain, resolver, selectors) {
  const found = [];
  await Promise.all(selectors.map(async (sel) => {
    const recs = await resolver.txt(`${sel}._domainkey.${domain}`);
    if (recs.some(isDkimRecord)) found.push(sel);
  }));
  return found.sort();
}

async function audit(domain, opts = {}) {
  const resolver = opts.resolver || makeResolver(opts.timeout || 5000);
  const selectors = opts.selectors || COMMON_SELECTORS;
  const [mx, apexTxt, dmarcTxt, mtaTxt, bimiTxt, dkim] = await Promise.all([
    resolver.mx(domain),
    resolver.txt(domain),
    resolver.txt(`_dmarc.${domain}`),
    resolver.txt(`_mta-sts.${domain}`),
    resolver.txt(`default._bimi.${domain}`),
    probeDkim(domain, resolver, selectors),
  ]);
  const spf = findSpf(apexTxt);
  const spfLookups = spf.record ? await countSpfLookups(domain, resolver, new Set(), 0) : 0;
  const g = {
    domain, mx, spf, spfLookups, dkim,
    dmarc: parseDmarc(dmarcTxt),
    mtaSts: mtaTxt.some((r) => /^v=STSv1\b/i.test(r.trim())),
    bimi: bimiTxt.some((r) => /^v=BIMI1\b/i.test(r.trim())),
  };
  return { domain, ...buildChecks(g), facts: g };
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
  L.push(`  ${bold(cyan('● mailward'))}  ${bold(r.domain)}`);
  L.push(`  ${dim('─'.repeat(48))}`);
  L.push(`  grade ${gc(bold(r.grade))}   score ${bold(r.score)}/100`);
  L.push('');
  for (const c of r.checks) {
    L.push(`  ${MARK[c.status]} ${bold(c.title.padEnd(20))} ${dim(c.detail || '')}`);
    if (c.fix && c.status !== 'pass' && c.status !== 'info')
      L.push(`      ${yellow('fix:')} ${dim(c.fix)}`);
  }
  L.push('');
  return L.join('\n');
}

// ---------- CLI ----------
const HELP = `
mailward - audit a domain's email authentication and deliverability.

Usage:
  mailward <domain> [options]

Options:
  --selector <name>  Extra DKIM selector to probe (repeatable)
  --timeout <ms>     DNS query timeout (default 5000)
  --json             Output JSON
  --quiet, -q        No output, exit code only (0 = grade A/B, 1 = C or worse)
  -h, --help         Show help
  -v, --version      Show version

Checks: MX, SPF (with recursive lookup counting), DKIM, DMARC, MTA-STS, BIMI.

Examples:
  mailward example.com
  mailward example.com --selector mycustom
  mailward example.com --json | jq '.grade'
`;

function parseArgs(argv) {
  const o = { domain: null, selectors: [...COMMON_SELECTORS], timeout: 5000, json: false, quiet: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--selector') o.selectors.push(argv[++i]);
    else if (a === '--timeout') o.timeout = Number(argv[++i]);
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
  if (!o.domain) { process.stderr.write(red('mailward: provide a domain\n')); process.exit(1); }

  const r = await audit(o.domain, { selectors: o.selectors, timeout: o.timeout });
  if (o.json) { process.stdout.write(JSON.stringify(r, null, 2) + '\n'); }
  else if (!o.quiet) { process.stdout.write(renderReport(r)); }
  process.exit(['A', 'B'].includes(r.grade) ? 0 : 1);
}

if (require.main === module) main();

module.exports = {
  findSpf, spfAll, spfLookupTerms, parseDmarc, isDkimRecord, gradeFromScore,
  buildChecks, audit, parseArgs,
};
