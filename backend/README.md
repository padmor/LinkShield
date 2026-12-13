# LinkShield API foundation

## Requirements

- Python 3.14.7 (or a compatible supported Python release)
- A PostgreSQL database; the planned hosted provider is Neon

## Local setup

From the repository root:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt
Copy-Item .env.example .env
```

Set `DATABASE_URL` in `.env` to the Neon connection string. Use the pooled connection string supplied by Neon where appropriate and retain `sslmode=require`. Keep `.env` private; it is excluded by `.gitignore`.

## Create the scan table

Run `backend/migrations/0001_create_scan_records.sql` once in the Neon SQL Editor. The migration stores scan metadata and JSON findings only. It must never contain actual passwords, credentials, API keys, or raw secrets.

## Run the API

```powershell
uvicorn app.main:app --app-dir backend --reload
```

- `GET /health` checks the API process.
- `GET /health/database` checks the configured PostgreSQL connection.

A successful API startup does not prove that Neon is connected. Confirm the database endpoint after setting `DATABASE_URL` and applying the migration.
