"""Inspect password-related source patterns without executing uploaded code.

This service collects bounded evidence for password identifiers, recognized
hashing APIs, and possible persistence operations. It does not judge whether
the observed implementation is secure; later audit stages make that decision.
"""

import re
from collections.abc import Sequence

from app.services.password_audit_files import ValidatedPasswordAuditFile


# Match common password variable names without capturing assigned values.
_PASSWORD_REFERENCE = re.compile(
    r"\b(?:password|password_hash|password_digest|passwd|pwd)\b",
    re.IGNORECASE,
)

# Recognize common password hashing and verification libraries/functions.
_HASHING_REFERENCE = re.compile(
    r"\b(?:bcrypt|argon2|scrypt|pbkdf2(?:_hmac)?|passlib|"
    r"generate_password_hash|check_password_hash|PasswordHasher|"
    r"hashpw|gensalt|verify_and_update)\b",
    re.IGNORECASE,
)

# Match common database, ORM, and key/value persistence operations.
_STORAGE_OPERATION = re.compile(
    r"(?:\b(?:insert|update|replace|upsert|execute|executemany|commit|"
    r"save|create|add|put|set)\s*\(|\bINSERT\s+INTO\b|\.save\s*\()",
    re.IGNORECASE,
)

MAX_INSPECTION_FINDINGS = 100


def inspect_password_storage_practices(
    files: Sequence[ValidatedPasswordAuditFile],
) -> dict[str, object]:
    """Collect safe evidence from validated in-memory source files.

    Findings contain only filenames, line numbers, categories, and fixed
    descriptions. Source lines and possible credential values are never copied.
    """
    if not files:
        raise ValueError("At least one validated source file is required.")

    findings: list[dict[str, object]] = []
    seen: set[tuple[str, int, str]] = set()
    findings_truncated = False

    def add_finding(
        filename: str,
        line_number: int,
        category: str,
        description: str,
    ) -> None:
        """Append unique evidence and flag only findings omitted at the cap."""
        nonlocal findings_truncated

        identity = (filename.casefold(), line_number, category)
        if identity in seen:
            return
        seen.add(identity)

        if len(findings) >= MAX_INSPECTION_FINDINGS:
            findings_truncated = True
            return

        findings.append(
            {
                "filename": filename,
                "line_number": line_number,
                "category": category,
                "description": description,
            }
        )

    for uploaded_file in files:
        # Read decoded text only; never execute or persist uploaded source.
        for line_number, source_line in enumerate(
            uploaded_file.text_content.splitlines(),
            start=1,
        ):
            has_password_reference = bool(
                _PASSWORD_REFERENCE.search(source_line)
            )

            if has_password_reference:
                add_finding(
                    uploaded_file.metadata.filename,
                    line_number,
                    "password_reference",
                    "A password-related identifier appears on this line.",
                )

            if _HASHING_REFERENCE.search(source_line):
                add_finding(
                    uploaded_file.metadata.filename,
                    line_number,
                    "hashing_reference",
                    "A recognized password-hashing or verification API appears.",
                )

            # Require a password reference on the same line to reduce noise.
            if has_password_reference and _STORAGE_OPERATION.search(source_line):
                add_finding(
                    uploaded_file.metadata.filename,
                    line_number,
                    "storage_reference",
                    "A possible persistence operation references a password identifier.",
                )

    return {
        "status": "inspection_completed",
        "files_inspected": len(files),
        "findings": findings,
        "findings_truncated": findings_truncated,
        "message": (
            "Password storage indicators collected. These observations are "
            "not a security verdict; further analysis is required."
        ),
    }
