#!/usr/bin/env node
'use strict';
const { createApp } = require('../lib/server.js');

const args = process.argv.slice(2);
if (args.includes('-h') || args.includes('--help')) {
  process.stdout.write(`
domainward - HTTP API over the mailward and dnsward audit engines.

Usage:
  domainward            start the server (reads PORT, default 8080)

Environment:
  PORT           port to listen on (default 8080)
  CACHE_TTL_MS   response cache TTL in ms (default 300000)
  RATE_LIMIT     requests per IP per minute (default 60)
  AUDIT_TIMEOUT  per-audit DNS timeout in ms (default 6000)

Endpoints:
  GET /v1/audit/{domain}         combined mail + dns report
  GET /v1/audit/mail/{domain}    email authentication
  GET /v1/audit/dns/{domain}     dns health
  GET /health                    liveness
`);
  process.exit(0);
}
if (args.includes('-v') || args.includes('--version')) {
  process.stdout.write(require('../package.json').version + '\n');
  process.exit(0);
}

const port = Number(process.env.PORT) || 8080;
const app = createApp({
  cacheTtl: Number(process.env.CACHE_TTL_MS) || 300000,
  rateLimit: Number(process.env.RATE_LIMIT) || 60,
  timeout: Number(process.env.AUDIT_TIMEOUT) || 6000,
  version: 'v' + require('../package.json').version,
});

app.listen(port, () => process.stdout.write(`domainward listening on http://localhost:${port}\n`));

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => app.close(() => process.exit(0)));
}
