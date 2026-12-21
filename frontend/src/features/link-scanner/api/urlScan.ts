/** Typed client for URL validation and the complete link security scan. */

export type PhishingFinding = {
  category:
    | "url_pattern" | "hostname" | "domain_structure" | "dns" | "https"
    | "threat_intelligence" | "brand_impersonation" | "domain_age"
    | "credential_form" | "script_obfuscation" | "page_identity" | "scam_behavior";
  severity: "low" | "medium" | "high";
  description: string;
  evidence: string;
  confidence: "low" | "medium" | "high";
  verification: "heuristic" | "observed" | "provider_confirmed";
};

export type SecurityReportResponse = {
  scan_id: string | null;
  status: "suspicious" | "no_obvious_threat" | "inconclusive";
  risk_score: number | null;
  risk_level: "low" | "moderate" | "high" | "critical" | "unknown";
  assessment: "low_risk" | "moderate_risk" | "high_risk" | "critical_risk" | "inconclusive";
  score_confidence: "low" | "medium" | "high" | "unknown";
  inspection_coverage: "complete" | "partial" | "limited";
  completed_checks: number;
  total_checks: number;
  unavailable_checks: Array<"threat_intelligence" | "domain_registration" | "website_content">;
  website_content_unavailable_reason: string | null;
  website_content_unavailable_message: string | null;
  threat_intelligence_source: string | null;
  threat_intelligence_match_scope: "exact_url" | null;
  threat_intelligence_checked_at: string | null;
  threat_intelligence_unavailable_reason: "rate_limited" | "provider_error" | "provider_unavailable" | "invalid_response" | null;
  confirmed_threats: number;
  suspicious_indicators: number;
  duplicate_findings_removed: number;
  evidence_breakdown: Record<string, number>;
  scoring_model_version: string;
  url: string;
  findings: PhishingFinding[];
  severity_counts: { low: number; medium: number; high: number };
  message: string;
};

export type DomainInspectionResponse = {
  domain: string;
  records: Record<string, { status: string; values: string[]; ttl_seconds: number | null }>;
  ip_assessment: Array<{ address: string; version: number; is_global: boolean; classification: string }>;
  message: string;
};

export type HttpsInspectionResponse = {
  domain: string;
  port: number;
  https_available: boolean;
  connection: { status: "connected" | "unavailable" | "timeout" | "blocked" | "error"; protocol_version?: string | null; cipher_suite?: string | null };
  certificate?: {
    present: boolean;
    trusted?: boolean | null;
    hostname_matches?: boolean | null;
    valid_from?: string | null;
    expires_at?: string | null;
    days_until_expiry?: number | null;
    issuer?: Record<string, string>;
    subject?: Record<string, string>;
    status: "valid" | "expired" | "not_yet_valid" | "hostname_mismatch" | "untrusted" | "unavailable" | "unknown";
  } | null;
  message: string;
};

export type RedirectInspectionResponse = {
  original_url: string;
  final_url: string | null;
  redirects: Array<{ source_url: string; destination_url: string; status_code: number; destination_validation: "accepted" | "blocked"; validation_reason: string | null }>;
  redirect_count: number;
  status: "completed" | "blocked" | "loop_detected" | "max_redirects_exceeded" | "unavailable" | "invalid_redirect";
  message: string;
};

export type LinkScanResponse = {
  report: SecurityReportResponse;
  redirects: RedirectInspectionResponse | null;
  inspectionWarnings: string[];
};

type UrlSubmissionResponse = {
  normalized_url: string;
  scheme: string;
  hostname: string;
  port: number | null;
  message: string;
};

const API_PREFIX = "/api/linkshield";

async function readApiError(response: Response): Promise<string> {
  try {
    const body: unknown = await response.json();
    if (typeof body === "object" && body !== null && "detail" in body) {
      const detail = (body as { detail?: unknown }).detail;
      if (typeof detail === "string") return detail;
      if (Array.isArray(detail)) {
        return detail.map((item) =>
          typeof item === "object" && item !== null && "msg" in item
            ? String((item as { msg: unknown }).msg)
            : "The submitted URL is invalid.",
        ).join(" ");
      }
    }
  } catch {
    // Use the stable fallback below when the server does not return JSON.
  }
  return response.status >= 500
    ? "The security service is temporarily unavailable. Please try again."
    : "The submitted URL could not be accepted. Check it and try again.";
}

async function postJson<T>(path: string, url: string): Promise<T> {
  const response = await fetch(`${API_PREFIX}/v1/scan/${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });
  if (!response.ok) throw new Error(await readApiError(response));
  return (await response.json()) as T;
}

async function optionalInspection<T>(path: string, url: string): Promise<{ result: T | null; warning: string | null }> {
  try {
    return { result: await postJson<T>(path, url), warning: null };
  } catch (error) {
    return {
      result: null,
      warning: error instanceof Error
        ? `${path} inspection: ${error.message}`
        : `${path} inspection could not be completed.`,
    };
  }
}

export async function scanUrl(url: string): Promise<LinkScanResponse> {
  const validationResponse = await fetch(`${API_PREFIX}/v1/scan/url`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });
  if (!validationResponse.ok) throw new Error(await readApiError(validationResponse));

  const validated = (await validationResponse.json()) as UrlSubmissionResponse;
  const normalizedUrl = validated.normalized_url;
  // The combined report already performs DNS and TLS checks. Do not repeat them
  // through separate endpoints during the same scan.
  const report = await postJson<SecurityReportResponse>("report", normalizedUrl);

  // Redirect inspection remains optional and runs after the main report to avoid
  // competing with its network checks for backend resources.
  const redirects = await optionalInspection<RedirectInspectionResponse>(
    "redirects",
    normalizedUrl,
  );

  return {
    report,
    redirects: redirects.result,
    inspectionWarnings: redirects.warning ? [redirects.warning] : [],
  };
}
