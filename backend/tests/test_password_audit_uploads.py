"""API tests for bounded password-audit multipart uploads."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_upload_openapi_documents_multiple_file_field() -> None:
    """Expose the multipart files field in Swagger without changing parsing."""
    operation = app.openapi()["paths"]["/api/v1/scan/password-audit/files"]["post"]
    request_body = operation["requestBody"]
    multipart_schema = request_body["content"]["multipart/form-data"]["schema"]

    assert request_body["required"] is True
    assert multipart_schema["required"] == ["files"]
    assert multipart_schema["properties"]["files"] == {
        "type": "array",
        "items": {"type": "string", "format": "binary"},
        "description": "Source files to validate (up to ten files).",
    }


def test_upload_returns_metadata_without_source_contents() -> None:
    """Accept a valid source file and expose metadata only."""
    source = b"password = input('Password: ')\n"

    response = client.post(
        "/api/v1/scan/password-audit/files",
        files=[("files", ("app.py", source, "text/plain"))],
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["accepted_files"] == [
        {"filename": "app.py", "file_size_bytes": len(source)}
    ]
    assert payload["total_size_bytes"] == len(source)
    assert "password = input" not in response.text


def test_upload_rejects_unsupported_extension() -> None:
    """Reject files outside the password-audit source allowlist."""
    response = client.post(
        "/api/v1/scan/password-audit/files",
        files=[("files", ("notes.txt", b"some text", "text/plain"))],
    )

    assert response.status_code == 422


def test_upload_rejects_binary_content() -> None:
    """Reject binary content before returning an accepted upload response."""
    response = client.post(
        "/api/v1/scan/password-audit/files",
        files=[("files", ("app.py", b"binary\x00content", "application/octet-stream"))],
    )

    assert response.status_code == 422


def test_upload_rejects_file_over_one_megabyte() -> None:
    """Stop reading when one upload exceeds its individual byte limit."""
    response = client.post(
        "/api/v1/scan/password-audit/files",
        files=[("files", ("large.py", b"a" * (1_048_576 + 1), "text/plain"))],
    )

    assert response.status_code == 413


def test_upload_rejects_more_than_ten_files_during_multipart_parsing() -> None:
    """Reject the eleventh file in Starlette parsing, before route processing."""
    files = [
        ("files", (f"module_{index}.py", b"pass", "text/plain"))
        for index in range(11)
    ]

    response = client.post("/api/v1/scan/password-audit/files", files=files)

    # Starlette raises HTTP 400 when its max_files parser limit is exceeded.
    assert response.status_code == 400
    assert "Too many files" in response.json()["detail"]


def test_upload_rejects_empty_file_content() -> None:
    """Do not report empty uploads as accepted source files."""
    response = client.post(
        "/api/v1/scan/password-audit/files",
        files=[("files", ("empty.py", b"", "text/plain"))],
    )

    assert response.status_code == 422


def test_upload_rejects_unexpected_form_field() -> None:
    """Allow only the expected multipart file field."""
    response = client.post(
        "/api/v1/scan/password-audit/files",
        files=[
            ("files", ("app.py", b"pass", "text/plain")),
            ("extra", (None, "unexpected")),
        ],
    )

    assert response.status_code == 400
