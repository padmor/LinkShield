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

## Threat intelligence coverage

LinkShield currently uses PhishTank for live phishing URL lookups.

- A positive result is accepted only when the URL is listed, community verified, and currently valid.
- Matches are recorded as exact URL matches with the provider name and lookup time.
- A provider timeout, invalid response, or rate limit is reported as unavailable. PhishTank documents HTTP 509 for rate limiting.
- A no match means only that PhishTank did not confirm the submitted URL. It does not mean the website is safe.
- Configure `PHISHTANK_APP_KEY` in the local environment to use an application key and improve the provider's request allowance. Never commit the key.

PhishTank permits commercial and non-commercial use of its API data, subject to its terms. Its community coverage is not exhaustive, so LinkShield combines provider results with independent domain, identity, and static page evidence.

Other feeds are not treated as interchangeable phishing sources. For example, URLhaus focuses on active malware distribution and explicitly excludes phishing submissions. A broader paid source such as Google Web Risk should only be enabled after its API costs, credentials, privacy handling, and expected request volume are configured and reviewed.

## Link-security regression validation

Run the reviewed offline hostname-impersonation corpus from the repository root:

```powershell
py -m pytest backend/tests/test_security_regression_corpus.py
```

The corpus records expected classifications, evidence notes, source kinds, and review dates. Its legitimate cases use domains listed in LinkShield's brand registry; its impersonation cases are synthetic examples and are not claims about live malicious websites. The regression test reports false positives, false negatives, accuracy, precision, recall, and specificity through its internal metric calculation. A perfect result on this small, curated corpus is a regression check only, not a measured estimate of real-world detection accuracy. Live malicious-site coverage still depends on current threat-intelligence sources and independently verified samples.
