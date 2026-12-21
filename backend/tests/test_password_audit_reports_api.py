"""API tests for the password-audit report endpoint."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_report_endpoint_documents_multipart_file_field() -> None:
    """Expose the report endpoint's required file picker in Swagger UI."""
    operation = app.openapi()["paths"]["/api/v1/scan/password-audit/report"]["post"]
    request_body = operation["requestBody"]
    multipart_schema = request_body["content"]["multipart/form-data"]["schema"]

    assert request_body["required"] is True
    assert multipart_schema["required"] == ["files"]
    assert multipart_schema["properties"]["files"] == {
        "type": "array",
        "items": {"type": "string", "format": "binary"},
        "description": "Source files to inspect (up to ten files).",
    }


def test_report_endpoint_combines_findings_without_source_or_secrets() -> None:
    """Return combined detector findings while excluding uploaded source content."""
    secret = "api-report-secret-must-not-leak-8142"
    source = (
        f"password = '{secret}'\n"
        "user.password = password\n"
        "db.add(user)\n"
        "logger.info(password)\n"
    ).encode("utf-8")

    response = client.post(
        "/api/v1/scan/password-audit/report",
        files=[("files", ("account.py", source, "text/plain"))],
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["files_inspected"] == 1
    assert payload["status"] == "completed_with_warnings"
    assert payload["findings"]
    assert {item["source"] for item in payload["findings"]} == {
        "plaintext_storage",
        "insecure_handling",
    }
    assert secret not in response.text
    assert "user.password = password" not in response.text
    assert "logger.info(password)" not in response.text


def test_report_endpoint_returns_clean_report_for_safe_source() -> None:
    """Return a valid empty report when neither detector finds a pattern."""
    response = client.post(
        "/api/v1/scan/password-audit/report",
        files=[("files", ("clean.py", b"def greet():\n    return 'hello'\n", "text/plain"))],
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["files_inspected"] == 1
    assert payload["findings"] == []
    assert payload["severity_counts"] == {"low": 0, "medium": 0, "high": 0}
    assert payload["confidence_counts"] == {"low": 0, "medium": 0, "high": 0}


def test_report_endpoint_rejects_empty_submission() -> None:
    """Require at least one uploaded source file."""
    response = client.post("/api/v1/scan/password-audit/report")

    assert response.status_code == 422


def test_report_endpoint_rejects_unsupported_file_extension() -> None:
    """Apply the same source-file allowlist as the upload-validation endpoint."""
    response = client.post(
        "/api/v1/scan/password-audit/report",
        files=[("files", ("notes.txt", b"password = 'value'", "text/plain"))],
    )

    assert response.status_code == 422
    assert "password = 'value'" not in response.text


def test_report_endpoint_rejects_binary_source() -> None:
    """Reject binary uploads before invoking the report service."""
    response = client.post(
        "/api/v1/scan/password-audit/report",
        files=[("files", ("binary.py", b"password\x00value", "application/octet-stream"))],
    )

    assert response.status_code == 422


def test_report_endpoint_rejects_file_over_one_megabyte() -> None:
    """Enforce the existing per-file upload limit on report requests."""
    response = client.post(
        "/api/v1/scan/password-audit/report",
        files=[
            ("files", ("large.py", b"a" * (1_048_576 + 1), "text/plain"))
        ],
    )

    assert response.status_code == 413


def test_report_endpoint_rejects_more_than_ten_files() -> None:
    """Enforce the parser-level maximum file count for report requests."""
    files = [
        ("files", (f"module_{index}.py", b"pass", "text/plain"))
        for index in range(11)
    ]

    response = client.post("/api/v1/scan/password-audit/report", files=files)

    assert response.status_code == 400
    assert "Too many files" in response.json()["detail"]


def test_report_endpoint_rejects_unexpected_form_fields() -> None:
    """Accept only the documented multipart 'files' field."""
    response = client.post(
        "/api/v1/scan/password-audit/report",
        files=[
            ("files", ("valid.py", b"pass", "text/plain")),
            ("extra", (None, "unexpected")),
        ],
    )

    # Starlette rejects unexpected multipart fields during form parsing.
    assert response.status_code == 400
