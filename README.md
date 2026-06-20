# domainward

[![npm](https://img.shields.io/npm/v/@bobfromarcher/domainward?color=cb3837&logo=npm)](https://www.npmjs.com/package/@bobfromarcher/domainward)
[![CI](https://github.com/bobfromarcher/domainward/actions/workflows/ci.yml/badge.svg)](https://github.com/bobfromarcher/domainward/actions/workflows/ci.yml)
[![license](https://img.shields.io/npm/l/@bobfromarcher/domainward?color=blue)](LICENSE)

One HTTP API over the [mailward](https://github.com/bobfromarcher/mailward) and [dnsward](https://github.com/bobfromarcher/dnsward) audit engines. A single request returns a domain's email-authentication report, its DNS-health report, and a combined overall grade. Built on Node's built-in `http`, with no third-party runtime code and no AI. Results are deterministic because everything is read from live DNS.

<p align="center"><img src="demo.svg" alt="a domainward API response" width="520"></p>

## Run it

```bash
npx @bobfromarcher/domainward
# domainward listening on http://localhost:8080
```

Or with Docker:

```bash
docker build -t domainward .
docker run -p 8080:8080 domainward
```

## Endpoints

| Method | Path | Returns |
| --- | --- | --- |
| GET | `/v1/audit/{domain}` | Combined mail and dns report with an overall grade |
| GET | `/v1/audit/mail/{domain}` | Email authentication (MX, SPF, DKIM, DMARC, MTA-STS, BIMI) |
| GET | `/v1/audit/dns/{domain}` | DNS health (A/AAAA, NS, SOA, CAA, TTL, DNSSEC) |
| GET | `/health` | Liveness |
| GET | `/` | A small HTML index of the endpoints |

You can also pass the domain as a query string: `GET /v1/audit?domain=example.com`.

### Example

```bash
curl https://your-host/v1/audit/stripe.com
```

```json
{
  "domain": "stripe.com",
  "overall": { "score": 81, "grade": "B" },
  "mail": { "score": 87, "grade": "B", "checks": [ ... ] },
  "dns":  { "score": 75, "grade": "C", "checks": [ ... ] }
}
```

Each entry in `checks` has an `id`, `title`, `status` (`pass`, `warn`, `fail`, `info`), a `detail`, and a `fix` when the check is not passing.

## Built in

- **Response cache.** Identical requests inside the TTL are served from memory and return `x-cache: HIT`. Default 5 minutes.
- **Rate limiting.** Per-IP, default 60 requests per minute. Over the limit returns `429` with `retry-after`.
- **Input validation.** Bare IPs, `localhost` and malformed names are rejected with `400`.
- **Hard timeout.** A slow audit returns `504` rather than hanging the connection.
- **CORS.** `access-control-allow-origin: *`, so it can be called from a browser.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `8080` | Listen port |
| `CACHE_TTL_MS` | `300000` | Response cache TTL |
| `RATE_LIMIT` | `60` | Requests per IP per minute |
| `AUDIT_TIMEOUT` | `6000` | Per-audit DNS timeout in ms |

## Deploy

The image is a plain Node server with no third-party dependencies, so it runs anywhere that runs a container or a Node process:

- **Docker / any VM:** `docker run -p 8080:8080 domainward`.
- **Render:** this repo includes a `render.yaml` blueprint. In Render, choose New, then Blueprint, connect the repo, and it provisions the service with a health check and a live HTTPS URL.
- **Railway:** New Project, Deploy from repo. Railway detects the Dockerfile and assigns `PORT` automatically.
- **Fly.io:** `fly launch` picks up the Dockerfile.

DNSSEC checking uses a direct UDP DNS query. Most container hosts allow outbound UDP on port 53, but some serverless platforms block raw UDP, in which case the DNSSEC check degrades to "not checked" and the rest of the audit still works. For that reason a container or VM is the most reliable host.

## A note on the vendored engines

`lib/mailward.js` and `lib/dnsward.js` are copies of the published [@bobfromarcher/mailward](https://www.npmjs.com/package/@bobfromarcher/mailward) and [@bobfromarcher/dnsward](https://www.npmjs.com/package/@bobfromarcher/dnsward) packages. Vendoring keeps this service fully self-contained with no install step and no version surprises at deploy time.

## Development

```bash
git clone https://github.com/bobfromarcher/domainward
cd domainward
node test/test.js
npm start
```

The server is created by `createApp(deps)` in `lib/server.js`, which accepts injected audit functions, a clock, and limits, so the whole API is tested without touching the network.

## License

MIT, bobfromarcher.
