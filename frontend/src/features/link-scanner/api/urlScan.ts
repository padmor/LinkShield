/**
 * Typed client for the public URL validation and phishing inspection endpoints.
 */

export type PhishingFinding = {
  category: "url_pattern" | "hostname" | "domain_structure" | "dns" | "https";
  severity: "low" | "medium" | "high";
  description: string;
  evidence: string;
};

export type PhishingScanResponse = {
  status: "suspicious" | "no_obvious_threat" | "inconclusive";
  risk_level: "low" | "medium" | "high" | "unknown";
  url: string;
  findings: PhishingFinding[];
  message: string;
};

type UrlSubmissionResponse = {
  normalized_url: string;
  scheme: string;
  hostname: string;
  port: number | null;
  message: string;
};

const API_PREFIX = "/api/linkshield";

/** Read useful validation details from FastAPI without exposing raw responses. */
async function readApiError(response: Response): Promise<string> {
  try {
    const body: unknown = await response.json();

    if (
      typeof body === "object" &&
      body !== null &&
      "detail" in body
    ) {
      const detail = (body as { detail?: unknown }).detail;
      if (typeof detail === "string") return detail;
      if (Array.isArray(detail)) {
        return detail
          .map((item) =>
            typeof item === "object" && item !== null && "msg" in item
              ? String((item as { msg: unknown }).msg)
              : "The submitted URL is invalid.",
          )
          .join(" ");
      }
    }
  } catch {
    // Use the stable fallback below when the server does not return JSON.
  }

  return response.status >= 500
    ? "The security service is temporarily unavailable. Please try again."
    : "The submitted URL could not be accepted. Check it and try again.";
}

/** Validate and normalize the URL before requesting the phishing assessment. */
export async function scanUrl(url: string): Promise<PhishingScanResponse> {
  const validationResponse = await fetch(`${API_PREFIX}/v1/scan/url`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });

  if (!validationResponse.ok) {
    throw new Error(await readApiError(validationResponse));
  }

  const validated = (await validationResponse.json()) as UrlSubmissionResponse;

  const scanResponse = await fetch(`${API_PREFIX}/v1/scan/phishing`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: validated.normalized_url }),
  });

  if (!scanResponse.ok) {
    throw new Error(await readApiError(scanResponse));
  }

  return (await scanResponse.json()) as PhishingScanResponse;
}
