"""Shared pytest setup for importing the backend application package."""

import sys
from pathlib import Path

# Resolve the backend directory relative to this file, not the shell's working path.
BACKEND_DIR = Path(__file__).resolve().parents[1]

# Match the import path used when Uvicorn starts with --app-dir backend.
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
