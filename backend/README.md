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

Set `DATABASE_URL` in `.env` to the Neon connection string. Use Neon's pooled connection string for application traffic and retain `sslmode=require`. Keep `.env` private; it is excluded by `.gitignore`.

### Threat intelligence configuration

The phishing inspection uses the PhishTank URL-check API to identify URLs with verified, currently valid phishing reports. Set `PHISHTANK_APP_KEY` in `.env` to an application key from a PhishTank account. The key is optional for a small number of lookups, but PhishTank applies stricter rate limits when no key is supplied.

LinkShield sends the submitted URL to PhishTank for this lookup. If the provider is unavailable or rate-limits the request, the threat-intelligence result is marked unavailable. A URL not found in PhishTank is not guaranteed safe.

## Database schema

The `scan_records` table already exists in the LinkShield Neon production database. The reference migration is in `backend/migrations/0001_create_scan_records.sql`; do not rerun it unless the database schema needs to be recreated.

The link report endpoint stores the risk index in `risk_score` and the complete non-secret report metadata in `findings` (JSONB). The stored target is limited to the URL origin so paths and query strings that may contain tokens are not retained. Never store actual passwords, credentials, API keys, database URLs, or raw secrets.

## Risk scoring

The risk index is an evidence-weighted ranking aid, not a probability. Severity, confidence, and verification method determine each finding's contribution. Repeated evidence is deduplicated, related indicators share a group, and only the strongest finding in each group contributes. A verified threat-intelligence match produces a critical risk result. Missing optional checks lower assessment confidence but do not add risk points. Inconclusive core inspections have no numerical score.

The scoring model is heuristic until calibrated against a labelled dataset of legitimate and malicious URLs. Do not interpret the score as a measured probability.

## Run the API

From the repository root:

```powershell
py -m uvicorn app.main:app --app-dir backend --reload
```

- `GET /health` checks that the API process is running.
- `GET /health/database` executes `SELECT 1` using the configured `DATABASE_URL`.
- `POST /api/v1/scan/url` validates and normalizes a target.
- `POST /api/v1/scan/domain` inspects DNS records.
- `POST /api/v1/scan/phishing` returns explainable phishing indicators.
- `POST /api/v1/scan/report` builds and persists the complete risk report.

The URL submission stage does not visit the submitted website, resolve DNS, follow redirects, or declare a URL safe. Network inspections use bounded timeouts and public-address validation. The API does not execute page scripts or submit forms.

A successful API startup does not prove that Neon is connected. The database health endpoint must return `{"status":"ok","database":"connected"}` to verify the runtime connection. The endpoint never returns connection details.
