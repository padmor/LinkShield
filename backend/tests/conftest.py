"""Shared test setup for importing the backend application package."""

import sys
from pathlib import Path

# Add the backend directory so tests use the same `app` imports as Uvicorn.
BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
