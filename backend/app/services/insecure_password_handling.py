"""Identify insecure password-handling patterns in validated source files.

This static-analysis service reports risky password hashing, explicit empty salts,
reversible encryption, hardcoded password literals, and password logging. It
never executes uploaded code or returns source lines or credential values.
"""

import re
from collections.abc import Sequence

from app.services.password_audit_files import ValidatedPasswordAuditFile


# Match exact password identifiers; derived names such as password_hash do not match.
_PASSWORD_IDENTIFIER = re.compile(
    r"(?<![A-Za-z0-9_])(?:password|passwd|pwd)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)

# Recognize direct assignment statements so simple raw-password aliases can be tracked.
_VARIABLE_ASSIGNMENT = re.compile(
    r"^\\s*(?P<name>[A-Za-z_]\\w*)\\s*=\\s*(?P<value>.+?)\\s*;?\\s*$"
)

# Fast general-purpose hashes are unsuitable for password storage.
_FAST_HASH_CALL = re.compile(
    r"\\b(?:hashlib\\.)?(?:md5|sha1|sha224|sha256|sha384|sha512)\\s*\\(",
    re.IGNORECASE,
)

# Detect explicit empty/null salts in common password KDF calls.
_KDF_CALL = re.compile(
    r"\\b(?:pbkdf2_hmac|scrypt)\\s*\\(",
    re.IGNORECASE,
)
_EMPTY_SALT = re.compile(
    r"(?:\\bsalt\\s*=\\s*(?:None|b?['\\\"]['\\\"])|"
    r",\\s*(?:None|b?['\\\"]['\\\"])\\s*,)",
    re.IGNORECASE,
)

# Encryption APIs are reversible and should not be used as password-storage hashes.
_ENCRYPTION_CALL = re.compile(
    r"\\b(?:encrypt|encryptor|Fernet)\\s*(?:\\.|\\()",
    re.IGNORECASE,
)

# Logging/output sinks that can expose a password when the same line references it.
_LOGGING_SINK = re.compile(
    r"\\b(?:print|pprint|logging\\.(?:debug|info|warning|error|exception|critical)|"
    r"logger\\.(?:debug|info|warning|error|exception|critical)|"
    r"console\\.(?:log|debug|info|warn|error))\\s*\\(",
    re.IGNORECASE,
)

# Literal password assignments are suspicious; the literal is never captured in output.
_HARDCODED_PASSWORD = re.compile(
    r"""^\\s*(?:(?:const|let|var)\\s+)?(?:self\\.)?
    (?:password|passwd|pwd)\\s*[:=]\\s*(['"])(?P<literal>[^'"\\n]+)\\1""",
    re.IGNORECASE | re.VERBOSE,
)

# Ignore comment-only lines across common source languages.
_COMMENT_ONLY_LINE = re.compile(r"^\\s*(?:#|//|--|;|/\\*|\\*|\\*/)")
MAX_INSECURE_HANDLING_FINDINGS = 100


def _is_comment_only_line(source_line: str) -> bool:
    """Return true for a line that contains only a source-code comment."""
    return bool(_COMMENT_ONLY_LINE.match(source_line))


def _identifiers(expression: str) -> set[str]:
    """Extract normalized identifiers without retaining source text."""
    return {
        token.casefold()
        for token in re.findall(r"\\b[A-Za-z_]\\w*\\b", expression)
    }


def _references_password(expression: str, raw_password_names: set[str]) -> bool:
    """Check whether an expression references a password or tracked raw alias."""
    if _PASSWORD_IDENTIFIER.search(expression):
        return True
    return bool(_identifiers(expression) & raw_password_names)


def identify_insecure_password_handling(
    files: Sequence[ValidatedPasswordAuditFile],
) -> dict[str, object]:
    """Return bounded, safe findings for common insecure password-handling patterns.

    The checks are heuristic. A finding identifies a pattern for human review;
    it does not prove that the code path executes or that a credential is exposed.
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
        severity: str,
        description: str,
    ) -> None:
        """Add one deduplicated finding without copying source or secret values."""
        nonlocal findings_truncated

        identity = (filename.casefold(), line_number, category)
        if identity in seen:
            return
        seen.add(identity)

        if len(findings) >= MAX_INSECURE_HANDLING_FINDINGS:
            findings_truncated = True
            return

        findings.append(
            {
                "filename": filename,
                "line_number": line_number,
                "category": category,
                "severity": severity,
                "description": description,
            }
        )

    for uploaded_file in files:
        lines = uploaded_file.text_content.splitlines()
        raw_password_names: set[str] = set()

        # Track simple aliases only; this is not a full language data-flow analysis.
        for source_line in lines:
            if _is_comment_only_line(source_line):
                continue

            assignment = _VARIABLE_ASSIGNMENT.match(source_line)
            if not assignment:
                continue

            name = assignment.group("name").casefold()
            expression = assignment.group("value")
            if (
                _PASSWORD_IDENTIFIER.fullmatch(name)
                or bool(_identifiers(expression) & raw_password_names)
            ):
                raw_password_names.add(name)

        for index, source_line in enumerate(lines):
            if _is_comment_only_line(source_line):
                continue

            line_number = index + 1
            references_password = _references_password(
                source_line,
                raw_password_names,
            )

            # Fast hashes are only reported when the same line handles a password.
            if references_password and _FAST_HASH_CALL.search(source_line):
                add_finding(
                    uploaded_file.metadata.filename,
                    line_number,
                    "weak_password_hash",
                    "high",
                    "A fast general-purpose hash is used with a password reference; "
                    "use a dedicated password-hashing algorithm.",
                )

            # Only explicit empty/null salts are reported; inferred absence is uncertain.
            if (
                references_password
                and _KDF_CALL.search(source_line)
                and _EMPTY_SALT.search(source_line)
            ):
                add_finding(
                    uploaded_file.metadata.filename,
                    line_number,
                    "empty_password_hash_salt",
                    "high",
                    "A password key-derivation call appears to use an empty or null salt.",
                )

            # Flag encryption calls only when the password itself is the input context.
            if references_password and _ENCRYPTION_CALL.search(source_line):
                add_finding(
                    uploaded_file.metadata.filename,
                    line_number,
                    "reversible_password_encryption",
                    "high",
                    "A reversible encryption API is used with a password reference; "
                    "password storage should use a dedicated password hash.",
                )

            if references_password and _LOGGING_SINK.search(source_line):
                add_finding(
                    uploaded_file.metadata.filename,
                    line_number,
                    "password_logging",
                    "high",
                    "A logging or output call references a password identifier.",
                )

            if _HARDCODED_PASSWORD.search(source_line):
                add_finding(
                    uploaded_file.metadata.filename,
                    line_number,
                    "hardcoded_password",
                    "high",
                    "A password variable is assigned a literal value in source code.",
                )

    return {
        "status": "insecure_handling_analysis_completed",
        "files_inspected": len(files),
        "findings": findings,
        "findings_truncated": findings_truncated,
        "message": (
            "Potential insecure password-handling patterns were checked. "
            "Static analysis is heuristic and requires human review."
        ),
    }
