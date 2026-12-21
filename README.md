# LinkShield

LinkShield is a public security-scanning API for checking suspicious links and auditing password-handling practices in authorized source code.

The service is designed to be used without user accounts or sign-in.

## Project structure

```text
LinkShield/
├── backend/
│   ├── app/                 # FastAPI application and database code
│   ├── migrations/          # SQL files that define database structure
│   ├── tests/               # Automated backend tests
│   ├── requirements.txt     # Python dependencies
│   └── README.md            # Backend setup and run instructions
├── .env.example             # Safe template for local environment settings
├── .gitignore               # Files that must stay out of Git
└── .vscode/                 # Shared, non-secret editor settings
```

### Backend files

- `app/main.py`: creates the FastAPI application and exposes health checks.
- `app/config.py`: reads settings and protects the database connection string.
- `app/database.py`: creates the SQLAlchemy engine and manages database sessions.
- `app/models.py`: describes the scan-record table using SQLAlchemy.
- `migrations/`: contains the SQL reference used to create the scan-record table.
- `tests/`: checks configuration handling and database model rules.

## Local setup

Use the detailed [backend setup guide](backend/README.md). In short, from the repository root:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt
Copy-Item .env.example .env
```

Set the private Neon connection string in `.env`. Never commit that file or share its contents.

Start the API:

```powershell
py -m uvicorn app.main:app --app-dir backend --reload
```

Open the interactive API documentation at `http://127.0.0.1:8000/docs`.

## Health checks

- `GET /health` confirms that the API process is running.
- `GET /health/database` runs a read-only `SELECT 1` query to confirm database connectivity.

A successful database check returns:

```json
{
  "status": "ok",
  "database": "connected"
}
```

## Data protection

The database stores scan metadata and findings only. Do not store submitted passwords, API keys, connection strings, or other raw secrets in scan records.

## Run tests

From the repository root, with the backend dependencies installed:

```powershell
py -m pytest backend/tests
```

## Development scope

The agreed product has two core modules:

1. Link Security Checker.
2. Plain-Text Password Detector for authorized source-code or audit material.

Development proceeds one module at a time. Do not add unrelated features or claim that a scanner capability is implemented until its code and tests are present.
