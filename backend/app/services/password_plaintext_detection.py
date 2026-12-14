"""Detect likely plaintext password persistence in validated source files.

A password reference alone is not a storage finding. This service looks for raw
password values flowing into recognizable database/ORM write operations. It
treats uploads as text only: no execution, persistence, or source-line output.
"""

import re
from collections.abc import Sequence

from app.services.password_audit_files import ValidatedPasswordAuditFile


# Match password fields exactly; derived fields such as password_hash are excluded.
_PASSWORD_FIELD = re.compile(
    r"(?<![A-Za-z0-9_])(?:password|passwd|pwd)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)

# Recognize common password-hashing APIs used before persistence.
_HASH_CALL = re.compile(
    r"\b(?:bcrypt\.(?:hashpw|hash)|argon2(?:\.PasswordHasher)?|"
    r"PasswordHasher|scrypt|pbkdf2(?:_hmac)?|generate_password_hash|"
    r"hash_password|make_password)\s*\(",
    re.IGNORECASE,
)

# Recognize common names for derived password values.
_HASHED_NAME = re.compile(
    r"(?:^|_)(?:password_hash|password_digest|passwd_hash|pwd_hash|"
    r"hashed_password|password_hashed)(?:$|_)",
    re.IGNORECASE,
)

_ATTRIBUTE_ASSIGNMENT = re.compile(
    r"\b(?P<object>[A-Za-z_]\w*)\s*\.\s*"
    r"(?P<field>password|passwd|pwd)\s*=\s*(?P<value>[^;]+)",
    re.IGNORECASE,
)
_CONSTRUCTOR_ASSIGNMENT = re.compile(
    r"\b(?P<model>[A-Za-z_]\w*)\s*\([^\n)]*"
    r"(?P<field>password|passwd|pwd)\s*=\s*(?P<value>[^,)]+)",
    re.IGNORECASE,
)
_VARIABLE_ASSIGNMENT = re.compile(
    r"^\s*(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<value>.+?)\s*;?\s*$"
)

_PERSISTENCE_CALL = re.compile(
    r"\b(?:add|add_all|commit|flush|save|create|insert|update|"
    r"executemany|execute|bulk_save_objects|merge|put)\s*\(",
    re.IGNORECASE,
)

# Capture target columns and their corresponding VALUES expressions separately.
_SQL_INSERT = re.compile(
    r"\bINSERT\s+INTO\b[^()]*\((?P<columns>[^)]*)\)\s*"
    r"VALUES\s*\((?P<values>[^)]*)\)",
    re.IGNORECASE | re.DOTALL,
)
_SQL_UPDATE = re.compile(
    r"\bUPDATE\b[\s\S]{0,300}?\bSET\b[\s\S]{0,200}?"
    r"(?<![A-Za-z0-9_])(?:password|passwd|pwd)(?![A-Za-z0-9_])\s*=\s*"
    r"(?P<value>[^,;\)]+)",
    re.IGNORECASE,
)

# Identify SQL write statements before parsing their password-column values.
_SQL_WRITE = re.compile(
    r"\\b(?:INSERT\\s+INTO|UPDATE)\\b",
    re.IGNORECASE,
)

# Avoid treating comment-only lines as executable code evidence.
_COMMENT_ONLY_LINE = re.compile(r"^\s*(?:#|//|--|;|/\*|\*|\*/)")

MAX_DETECTION_FINDINGS = 100
MAX_SINK_LOOKAHEAD_LINES = 12
MAX_SQL_STATEMENT_LINES = 20


def _is_comment_only_line(source_line: str) -> bool:
    """Ignore comment-only lines across the supported source formats."""
    return bool(_COMMENT_ONLY_LINE.match(source_line))


def _is_hash_expression(expression: str, hashed_names: set[str]) -> bool:
    """Return true when an expression visibly uses or references a known hash."""
    if _HASH_CALL.search(expression):
        return True

    identifiers = {
        token.casefold()
        for token in re.findall(r"\b[A-Za-z_]\w*\b", expression)
    }
    return any(
        _HASHED_NAME.search(name) or name in hashed_names
        for name in identifiers
    )


def _contains_raw_password_reference(
    expression: str,
    raw_password_names: set[str],
    hashed_names: set[str],
) -> bool:
    """Check whether a write expression refers to a raw password variable."""
    identifiers = {
        token.casefold()
        for token in re.findall(r"\b[A-Za-z_]\w*\b", expression)
    }
    return any(
        _PASSWORD_FIELD.fullmatch(name) or name in raw_password_names
        for name in identifiers
    ) and not _is_hash_expression(expression, hashed_names)


def _sql_password_value(statement: str) -> str | None:
    """Return the value expression mapped to an exact password column."""
    insert_match = _SQL_INSERT.search(statement)
    if insert_match:
        columns = [
            column.strip().strip("\"'[]").casefold()
            for column in insert_match.group("columns").split(",")
        ]
        values = [
            value.strip()
            for value in insert_match.group("values").split(",")
        ]

        # Only pair values when the simple column/value lists align safely.
        if len(columns) == len(values):
            for column, value in zip(columns, values):
                if _PASSWORD_FIELD.fullmatch(column):
                    return value

    update_match = _SQL_UPDATE.search(statement)
    if update_match:
        return update_match.group("value").strip()

    return None


def detect_plaintext_password_storage(
    files: Sequence[ValidatedPasswordAuditFile],
) -> dict[str, object]:
    """Find likely raw password values being written to persistent storage.

    Findings contain evidence locations and fixed descriptions only. Source
    lines and literal credential values are never copied into the result.
    Static analysis is heuristic and findings require human review.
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
        confidence: str,
        description: str,
    ) -> None:
        """Add bounded, deduplicated evidence without retaining source text."""
        nonlocal findings_truncated

        identity = (filename.casefold(), line_number, category)
        if identity in seen:
            return
        seen.add(identity)

        if len(findings) >= MAX_DETECTION_FINDINGS:
            findings_truncated = True
            return

        findings.append(
            {
                "filename": filename,
                "line_number": line_number,
                "category": category,
                "confidence": confidence,
                "description": description,
            }
        )

    for uploaded_file in files:
        lines = uploaded_file.text_content.splitlines()
        raw_password_names: set[str] = set()
        hashed_names: set[str] = set()

        # First pass tracks simple variable aliases and visibly hashed values.
        for source_line in lines:
            if _is_comment_only_line(source_line):
                continue

            assignment = _VARIABLE_ASSIGNMENT.match(source_line)
            if not assignment:
                continue

            name = assignment.group("name").casefold()
            expression = assignment.group("value")

            if _HASH_CALL.search(expression) or _HASHED_NAME.search(name):
                hashed_names.add(name)
            elif _PASSWORD_FIELD.search(name) or any(
                token.casefold() in raw_password_names
                for token in re.findall(r"\b[A-Za-z_]\w*\b", expression)
            ):
                raw_password_names.add(name)

        # Second pass correlates password-field assignments with write operations.
        for index, source_line in enumerate(lines):
            if _is_comment_only_line(source_line):
                continue

            line_number = index + 1
            lookahead = lines[
                index : min(len(lines), index + MAX_SINK_LOOKAHEAD_LINES + 1)
            ]
            has_persistence_call = any(
                not _is_comment_only_line(candidate)
                and _PERSISTENCE_CALL.search(candidate)
                for candidate in lookahead
            )

            for match in _ATTRIBUTE_ASSIGNMENT.finditer(source_line):
                value_expression = match.group("value").strip()
                if (
                    has_persistence_call
                    and _contains_raw_password_reference(
                        value_expression,
                        raw_password_names,
                        hashed_names,
                    )
                ):
                    add_finding(
                        uploaded_file.metadata.filename,
                        line_number,
                        "plaintext_password_storage",
                        "high",
                        "A raw password value appears assigned to a password field "
                        "near a database or ORM persistence operation.",
                    )

            for match in _CONSTRUCTOR_ASSIGNMENT.finditer(source_line):
                value_expression = match.group("value").strip()
                if (
                    has_persistence_call
                    and _contains_raw_password_reference(
                        value_expression,
                        raw_password_names,
                        hashed_names,
                    )
                ):
                    add_finding(
                        uploaded_file.metadata.filename,
                        line_number,
                        "plaintext_password_storage",
                        "medium",
                        "A raw password value appears in a model constructor near "
                        "a database or ORM persistence operation.",
                    )

            # SQL analysis is limited to a bounded statement window.
            if _SQL_WRITE.search(source_line):
                statement_lines = lines[
                    index : min(len(lines), index + MAX_SQL_STATEMENT_LINES)
                ]
                statement = "\n".join(
                    line for line in statement_lines
                    if not _is_comment_only_line(line)
                )
                password_value = _sql_password_value(statement)

                if password_value and not _is_hash_expression(
                    password_value,
                    hashed_names,
                ):
                    if _contains_raw_password_reference(
                        password_value,
                        raw_password_names,
                        hashed_names,
                    ):
                        add_finding(
                            uploaded_file.metadata.filename,
                            line_number,
                            "plaintext_password_storage",
                            "high",
                            "A SQL write maps a raw password variable to a password column.",
                        )
                    elif re.fullmatch(r"(?:\?|%s|:[A-Za-z_]\w*|\$\d+)", password_value):
                        add_finding(
                            uploaded_file.metadata.filename,
                            line_number,
                            "possible_plaintext_password_storage",
                            "low",
                            "A SQL write maps a parameter placeholder to a password "
                            "column; inspect the bound value to confirm whether it is hashed.",
                        )

    return {
        "status": "detection_completed",
        "files_inspected": len(files),
        "findings": findings,
        "findings_truncated": findings_truncated,
        "message": (
            "Potential plaintext password storage patterns were checked. "
            "Static analysis cannot prove runtime data flow; review each finding."
        ),
    }
