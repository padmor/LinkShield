# LinkShield API foundation

## Requirements

- Python 3.14.7 (or a compatible supported Python release)
- PostgreSQL; the hosted database is Neon

## Local setup

From the repository root:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt
Copy-Item .env.example .env
```

Set `DATABASE_URL` in `.env` to the Neon connection string. Use Neon's pooled connection string where appropriate and retain `sslmode=require`. Keep `.env` private; it is excluded by `.gitignore`.

### Threat intelligence configuration

The phishing inspection uses the PhishTank URL-check API to identify URLs with verified, currently valid phishing reports. Set `PHISHTANK_APP_KEY` in `.env` to an application key from a PhishTank account. The key is optional for a small number of lookups, but PhishTank applies stricter rate limits when no key is supplied.

LinkShield sends the submitted URL to PhishTank for this lookup. If the provider is unavailable or rate-limits the request, the threat-intelligence result is marked unavailable and the scan is inconclusive unless another finding already indicates risk. A URL not found in PhishTank is not guaranteed safe.

## Database schema

The `scan_records` table already exists in the LinkShield Neon production database. The reference migration is in `backend/migrations/0001_create_scan_records.sql`; do not rerun it unless the database schema needs to be recreated.

The table stores scan metadata and JSON findings only. Never store actual passwords, credentials, API keys, or raw secrets.

## Run the API

From the repository root:

```powershell
uvicorn app.main:app --app-dir backend --reload
```

- `GET /health` checks that the API process is running.
- `GET /health/database` executes `SELECT 1` using the configured `DATABASE_URL`.
- `POST /api/v1/scan/url` accepts a URL, validates its scheme and hostname, and returns a normalized target with HTTP 202.
- `POST /api/v1/scan/domain` accepts a URL and inspects its hostname's A, AAAA, MX, NS, TXT, CAA, and SOA DNS records.
- `POST /api/v1/scan/phishing` combines URL heuristics, PhishTank threat-intelligence results, DNS evidence, and TLS certificate evidence.

Domain inspection reports DNS lookup outcomes, record values, TTLs, and whether returned A/AAAA addresses are globally routable. DNS queries have bounded timeouts and are performed concurrently. This endpoint does not fetch the website, connect to returned IP addresses, follow redirects, or decide whether a domain is malicious.

The URL submission stage does not visit the submitted website, resolve DNS, follow redirects, or declare a URL safe. Those protections must be implemented before any server-side website fetching is added.

A successful API startup does not prove that Neon is connected. The database health endpoint must return `{"status":"ok","database":"connected"}` to verify the runtime connection. The endpoint never returns connection details.
