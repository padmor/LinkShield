/**
 * Typed client for the password-audit file upload and reporting endpoint.
 *
 * The API returns finding metadata only; this client never reads or sends
 * file contents outside the multipart upload request.
 */

export type PasswordAuditSeverity = "low" | "medium" | "high";
export type PasswordAuditConfidence = "low" | "medium" | "high";

export type PasswordAuditFinding = {
  filename: string;
  line_number: number;
  source: "plaintext_storage" | "insecure_handling";
  category: string;
  severity: PasswordAuditSeverity;
  confidence: PasswordAuditConfidence;
  description: string;
};

export type PasswordAuditReport = {
  status: "completed" | "completed_with_warnings";
  files_inspected: number;
  findings: PasswordAuditFinding[];
  severity_counts: Record<PasswordAuditSeverity, number>;
  confidence_counts: Record<PasswordAuditConfidence, number>;
  findings_truncated: boolean;
  message: string;
};

const API_PREFIX = "/api/linkshield";

/** Return a safe, user-readable message without exposing server response data. */
async function readApiError(response: Response): Promise<string> {
  // Keep server validation details out of the UI because they may contain
  // information about submitted data that should not be displayed.
  if (response.status === 413) {
    return "The selected files are too large. Choose smaller files and try again.";
  }

  if (response.status === 415 || response.status === 422) {
    return "One or more files could not be accepted. Check the file types and try again.";
  }

  return response.status >= 500
    ? "The password-audit service is temporarily unavailable. Please try again."
    : "The files could not be submitted. Check your selection and try again.";
}

/** Upload selected source files and return metadata-only password-audit findings. */
export async function scanPasswordFiles(
  files: File[],
): Promise<PasswordAuditReport> {
  if (files.length === 0) {
    throw new Error("Select at least one file to audit.");
  }

  // Repeated "files" fields match FastAPI's list[UploadFile] request parameter.
  const formData = new FormData();
  files.forEach((file) => formData.append("files", file));

  const response = await fetch(
    `${API_PREFIX}/v1/scan/password-audit/report`,
    {
      method: "POST",
      // Do not set Content-Type manually; the browser adds the multipart boundary.
      body: formData,
    },
  );

  if (!response.ok) {
    throw new Error(await readApiError(response));
  }

  return (await response.json()) as PasswordAuditReport;
}
