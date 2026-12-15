"""Combine password-audit detectors into one safe, typed report.

The service operates only on already validated in-memory files. It never stores
or returns uploaded source text, and it keeps impact severity separate from
confidence in the static-analysis evidence.
"""

from collections.abc import Sequence

from app.schemas.password_audit_report import (
    PasswordAuditConfidenceCounts,
    PasswordAuditFinding,
    PasswordAuditReportResponse,
    PasswordAuditSeverityCounts,
)
from app.services.insecure_password_handling import (
    identify_insecure_password_handling,
)
from app.services.password_audit_files import ValidatedPasswordAuditFile
from app.services.password_plaintext_detection import (
    detect_plaintext_password_storage,
)

# Bound the combined public response even though each detector has its own cap.
MAX_PASSWORD_AUDIT_REPORT_FINDINGS = 100

# SQL placeholders are less certain and represent a possible, not confirmed, issue.
_PLAINTEXT_SEVERITY = {
    "plaintext_password_storage": "high",
    "possible_plaintext_password_storage": "medium",
}


def generate_password_audit_report(
    files: Sequence[ValidatedPasswordAuditFile],
) -> PasswordAuditReportResponse:
    """Run both password detectors and return one bounded, metadata-only report.

    Detector messages are fixed descriptions; no source snippets or credential
    values are copied into the public report. Findings are deduplicated by their
    file location, source detector, and category before the combined limit.
    """
    if not files:
        raise ValueError("At least one validated source file is required.")

    # Reuse the existing independently tested detection engines.
    plaintext_result = detect_plaintext_password_storage(files)
    handling_result = identify_insecure_password_handling(files)

    candidates: list[PasswordAuditFinding] = []
    seen: set[tuple[str, int, str, str]] = set()

    # Normalize plaintext-storage evidence into the shared report contract.
    for item in plaintext_result["findings"]:
        category = str(item["category"])
        finding = PasswordAuditFinding(
            filename=str(item["filename"]),
            line_number=int(item["line_number"]),
            source="plaintext_storage",
            category=category,
            severity=_PLAINTEXT_SEVERITY[category],
            confidence=str(item["confidence"]),
            description=str(item["description"]),
        )
        identity = (
            finding.filename.casefold(),
            finding.line_number,
            finding.source,
            finding.category,
        )
        if identity not in seen:
            seen.add(identity)
            candidates.append(finding)

    # Handling patterns are high impact, but remain medium-confidence heuristics.
    for item in handling_result["findings"]:
        finding = PasswordAuditFinding(
            filename=str(item["filename"]),
            line_number=int(item["line_number"]),
            source="insecure_handling",
            category=str(item["category"]),
            severity=str(item["severity"]),
            confidence="medium",
            description=str(item["description"]),
        )
        identity = (
            finding.filename.casefold(),
            finding.line_number,
            finding.source,
            finding.category,
        )
        if identity not in seen:
            seen.add(identity)
            candidates.append(finding)

    # Preserve detector order and explicitly report any omitted combined results.
    findings_truncated = (
        bool(plaintext_result["findings_truncated"])
        or bool(handling_result["findings_truncated"])
        or len(candidates) > MAX_PASSWORD_AUDIT_REPORT_FINDINGS
    )
    findings = candidates[:MAX_PASSWORD_AUDIT_REPORT_FINDINGS]

    # Derive summaries from the exact findings returned to the caller.
    severity_counts = {"low": 0, "medium": 0, "high": 0}
    confidence_counts = {"low": 0, "medium": 0, "high": 0}
    for finding in findings:
        severity_counts[finding.severity] += 1
        confidence_counts[finding.confidence] += 1

    # Static analysis cannot establish runtime behavior, even for a clean scan.
    return PasswordAuditReportResponse(
        status="completed_with_warnings",
        files_inspected=len(files),
        findings=findings,
        severity_counts=PasswordAuditSeverityCounts(**severity_counts),
        confidence_counts=PasswordAuditConfidenceCounts(**confidence_counts),
        findings_truncated=findings_truncated,
        message=(
            "Password audit completed. Static analysis is heuristic, may miss "
            "runtime behavior, and requires human review of its findings."
        ),
    )
