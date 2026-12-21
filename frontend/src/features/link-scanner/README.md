# Link scanner

The public link scanner uses the existing FastAPI endpoints through a same-origin
Next.js rewrite. The UI remains in the scanner-entry feature while API request
and response types live in this feature.

## Request flow

1. `POST /api/v1/scan/url` validates and normalizes the submitted URL.
2. `POST /api/v1/scan/phishing` inspects the normalized URL for explainable indicators.
3. The scanner displays the backend status, findings, evidence, and advisory message.

The API client is in `src/features/link-scanner/api/urlScan.ts`.

## Backend connection

For local development, the Next.js rewrite targets `http://127.0.0.1:8000` by default.
Set `LINKSHIELD_API_URL` when the backend runs at a different origin. Restart the
Next.js development server after changing this environment variable.

Password-audit frontend integration is a separate module and is not included here.
