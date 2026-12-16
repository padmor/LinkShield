"use client";

import { useState, type ChangeEvent, type FormEvent } from "react";

import {
  ScanStatePanel,
  type ScanPanelState,
} from "@/features/scanner-entry/components/ScanStatePanel";
import {
  scanUrl,
  type LinkScanResponse,
} from "@/features/link-scanner/api/urlScan";
import {
  scanPasswordFiles,
  type PasswordAuditReport,
} from "@/features/password-audit/api/passwordAudit";

export function ScannerBar() {
  const [checkType, setCheckType] = useState<"link" | "password">("link");
  const [websiteUrl, setWebsiteUrl] = useState("");
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
  const [pasteMessage, setPasteMessage] = useState("");
  const [panelState, setPanelState] = useState<ScanPanelState | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | undefined>();
  const [scanResult, setScanResult] = useState<LinkScanResponse | null>(null);
  const [passwordReport, setPasswordReport] = useState<PasswordAuditReport | null>(null);

  // Clear old output whenever the user changes the selected input.
  const clearPreviousResult = () => {
    setPanelState(null);
    setErrorMessage(undefined);
    setScanResult(null);
    setPasswordReport(null);
  };

  // Read a URL from the clipboard and place it in the scanner input.
  const pasteFromClipboard = async () => {
    try {
      const clipboardText = await navigator.clipboard.readText();

      if (!clipboardText.trim()) {
        setPasteMessage("Your clipboard is empty.");
        return;
      }

      setWebsiteUrl(clipboardText.trim());
      clearPreviousResult();
      setPasteMessage("URL pasted.");
    } catch {
      // Clipboard access can be blocked by browser permissions or an insecure context.
      setPasteMessage("Clipboard access unavailable. Paste the URL manually.");
    }
  };

  // Determine the overall link status using the report and the supporting inspections.
  const getLinkPanelState = (result: LinkScanResponse): ScanPanelState => {
    const report = result.report;
    const certificateStatus = result.https?.certificate?.status;
    const hasBlockedRedirect = result.redirects?.redirects.some(
      (hop) => hop.destination_validation === "blocked",
    );
    const hasUnsafeAddress = result.domain?.ip_assessment.some(
      (address) => !address.is_global,
    );

    if (
      hasUnsafeAddress ||
      hasBlockedRedirect ||
      ["expired", "hostname_mismatch", "untrusted", "not_yet_valid"].includes(
        certificateStatus ?? "",
      )
    ) {
      return "dangerous";
    }

    if (
      report.status === "inconclusive" ||
      result.redirects?.status === "unavailable" ||
      result.redirects?.status === "loop_detected" ||
      result.redirects?.status === "max_redirects_exceeded" ||
      result.redirects?.status === "invalid_redirect"
    ) {
      return report.status === "suspicious" ? "warning" : "inconclusive";
    }

    if (report.status === "suspicious") {
      return report.severity_counts.high > 0 ? "dangerous" : "warning";
    }

    if (
      result.inspectionWarnings.length > 0 ||
      !result.https?.https_available ||
      result.https?.certificate?.status !== "valid"
    ) {
      return "warning";
    }

    return "safe";
  };

  // Display only safe finding metadata returned by the password-audit API.
  const getPasswordPanelState = (report: PasswordAuditReport): ScanPanelState => {
    if (report.findings.length === 0) return "password-safe";
    return report.severity_counts.high > 0 ? "password-danger" : "password-warning";
  };

  // Store selected source files without reading their contents in the browser.
  const handleFileSelection = (event: ChangeEvent<HTMLInputElement>) => {
    setSelectedFiles(Array.from(event.target.files ?? []));
    setPasteMessage("");
    clearPreviousResult();
  };

  // Submit either a URL or the selected audit files to its corresponding backend module.
  const handleScan = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();

    setErrorMessage(undefined);
    setScanResult(null);
    setPasswordReport(null);
    setPasteMessage("");

    if (checkType === "password") {
      if (selectedFiles.length === 0) {
        setPanelState("failed");
        setErrorMessage("Select at least one source file to audit.");
        return;
      }

      try {
        setIsScanning(true);
        setPanelState("loading");

        const report = await scanPasswordFiles(selectedFiles);
        setPasswordReport(report);
        setPanelState(getPasswordPanelState(report));
      } catch (error) {
        // The API client returns safe messages and does not expose uploaded content.
        setErrorMessage(
          error instanceof Error
            ? error.message
            : "The password-audit service could not complete the scan.",
        );
        setPanelState("failed");
      } finally {
        setIsScanning(false);
      }

      return;
    }

    const submittedUrl = websiteUrl.trim();

    if (!submittedUrl) {
      setPanelState("empty");
      return;
    }

    try {
      const parsedUrl = new URL(
        submittedUrl.includes("://") ? submittedUrl : `https://${submittedUrl}`,
      );

      if (
        !["http:", "https:"].includes(parsedUrl.protocol) ||
        !parsedUrl.hostname.includes(".")
      ) {
        setPanelState("invalid-url");
        return;
      }

      setWebsiteUrl(parsedUrl.toString());
      setIsScanning(true);
      setPanelState("loading");

      const result = await scanUrl(parsedUrl.toString());
      setScanResult(result);
      setWebsiteUrl(result.report.url);
      setPanelState(getLinkPanelState(result));
    } catch (error) {
      // Show safe API validation details when available, otherwise use a fallback.
      setErrorMessage(
        error instanceof Error
          ? error.message
          : "The security service could not complete the scan.",
      );
      setPanelState("failed");
    } finally {
      setIsScanning(false);
    }
  };

  // Convert structured link results into readable evidence for the shared result panel.
  const linkFindings = scanResult ? formatLinkFindings(scanResult) : [];

  // Include report and inspection notes without exposing source code or secrets.
  const linkAdvice = scanResult
    ? [
        `Assessment: ${scanResult.report.assessment.replace(/_/g, " ")}. ${scanResult.report.deducted_points} point(s) deducted.`,
        scanResult.report.message,
        scanResult.domain?.message,
        scanResult.https?.message,
        scanResult.redirects?.message,
        ...scanResult.inspectionWarnings,
      ]
        .filter(Boolean)
        .join(" ")
    : undefined;

  // Keep password findings limited to metadata; never display submitted secret values.
  const passwordFindings =
    passwordReport?.findings.map(
      (finding) =>
        `${finding.severity.toUpperCase()} · ${finding.confidence.toUpperCase()} confidence: ${finding.description} (File: ${finding.filename}, line: ${finding.line_number})`,
    ) ?? [];

  const visibleFindings = checkType === "password" ? passwordFindings : linkFindings;
  const visibleAdvice =
    checkType === "password" && passwordReport ? passwordReport.message : linkAdvice;
  const visibleScore = checkType === "link" ? scanResult?.report.score : undefined;

  return (
    <div className="w-full">
      <form
        aria-label="Choose a security check"
        className="flex w-full flex-col gap-3"
        onSubmit={handleScan}
      >
        {checkType === "link" ? (
          <>
            <label htmlFor="scanner-url" className="sr-only">
              Website URL
            </label>
            <div className="w-full rounded-xl border border-slate-300 bg-white shadow-sm">
              <input
                id="scanner-url"
                name="url"
                type="text"
                inputMode="url"
                autoComplete="url"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                value={websiteUrl}
                disabled={isScanning}
                onChange={(event) => {
                  setWebsiteUrl(event.target.value);
                  setPasteMessage("");
                  clearPreviousResult();
                }}
                placeholder="Enter a URL to scan..."
                className="min-h-14 w-full rounded-xl bg-transparent px-4 text-base text-slate-900 outline-none placeholder:text-slate-500 focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-blue-700 disabled:opacity-70"
              />
            </div>
          </>
        ) : (
          <div className="rounded-xl border border-slate-300 bg-white p-4 shadow-sm sm:p-5">
            <label
              htmlFor="password-audit-files"
              className="block text-sm font-semibold text-slate-900"
            >
              Select source files to audit
            </label>
            <p className="mt-1 text-sm text-slate-600">
              Upload code files you are authorized to review. Password values and source contents are not shown in the report.
            </p>
            <input
              id="password-audit-files"
              name="files"
              type="file"
              multiple
              disabled={isScanning}
              onChange={handleFileSelection}
              className="mt-4 block min-h-12 w-full cursor-pointer rounded-lg border border-slate-300 bg-slate-50 text-sm text-slate-700 file:mr-4 file:min-h-12 file:border-0 file:bg-slate-800 file:px-4 file:text-sm file:font-medium file:text-white hover:file:bg-slate-700 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-700 disabled:cursor-not-allowed disabled:opacity-60"
            />
            {selectedFiles.length > 0 && (
              <p className="mt-3 text-sm text-slate-600" role="status" aria-live="polite">
                {selectedFiles.length} file(s) selected:{" "}
                {selectedFiles.map((file) => file.name).join(", ")}
              </p>
            )}
          </div>
        )}

        <div className="flex w-full flex-col gap-2 sm:flex-row sm:items-center">
          <div className="flex min-h-12 flex-1 gap-2">
            {checkType === "link" && (
              <button
                type="button"
                onClick={pasteFromClipboard}
                disabled={isScanning}
                aria-label="Paste from clipboard"
                title="Paste from clipboard"
                className="flex min-h-12 min-w-12 items-center justify-center rounded-lg bg-slate-800 text-white transition-colors hover:bg-slate-700 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-800 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {/* Clipboard icon keeps the paste action clear without adding a text label. */}
                <svg
                  aria-hidden="true"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  className="h-5 w-5"
                >
                  <rect x="8" y="4" width="12" height="16" rx="2" />
                  <path d="M16 4.5V3.8A1.8 1.8 0 0 0 14.2 2h-8A2.2 2.2 0 0 0 4 4.2v12A1.8 1.8 0 0 0 5.8 18H8" />
                  <path d="M12 12h4m-2-2v4" />
                </svg>
              </button>
            )}

            <button
              type="submit"
              disabled={isScanning}
              className="min-h-12 flex-1 rounded-lg bg-slate-800 px-6 text-sm font-medium text-white transition-colors hover:bg-slate-700 disabled:cursor-wait disabled:opacity-60"
            >
              {isScanning ? "Scanning..." : checkType === "password" ? "Audit Files" : "Scan"}
            </button>
          </div>

          <label htmlFor="scanner-type" className="sr-only">
            Security check type
          </label>
          <select
            id="scanner-type"
            value={checkType}
            disabled={isScanning}
            onChange={(event) => {
              setCheckType(event.target.value as "link" | "password");
              setPasteMessage("");
              clearPreviousResult();
            }}
            className="min-h-12 w-full rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-800 outline-none focus-visible:ring-2 focus-visible:ring-blue-700 disabled:opacity-70 sm:ml-auto sm:w-56"
          >
            <option value="link">Link Security Check</option>
            <option value="password">Plain Password Security Check</option>
          </select>
        </div>
      </form>

      {pasteMessage && (
        <p className="mt-2 px-1 text-sm text-slate-600" role="status" aria-live="polite">
          {pasteMessage}
        </p>
      )}

      {panelState && (
        <div className="mt-4">
          <ScanStatePanel
            state={panelState}
            website={checkType === "link" ? websiteUrl || undefined : undefined}
            score={visibleScore}
            findings={visibleFindings}
            advice={visibleAdvice}
            errorMessage={errorMessage}
          />
        </div>
      )}
    </div>
  );
}

/** Keep every returned inspection visible in the existing expandable details area. */
function formatLinkFindings(result: LinkScanResponse): string[] {
  const findings = result.report.findings.map(
    (finding) =>
      `${finding.severity.toUpperCase()}: ${finding.description} Evidence: ${finding.evidence}`,
  );

  if (result.domain) {
    findings.push(`Domain inspection: ${result.domain.domain}.`);
    findings.push(
      ...Object.entries(result.domain.records).map(([recordType, record]) => {
        const values = record.values
          .slice(0, 3)
          .map((value) => (value.length > 160 ? `${value.slice(0, 157)}...` : value));
        const valueSummary = values.length > 0 ? `: ${values.join(", ")}` : "";
        return `DNS ${recordType}: ${record.status}${valueSummary}.`;
      }),
    );
    findings.push(
      ...result.domain.ip_assessment.map(
        (address) =>
          `DNS address ${address.address}: ${address.classification.replace(/_/g, " ")}.`,
      ),
    );
  }

  if (result.https) {
    const certificate = result.https.certificate;
    findings.push(
      `HTTPS: ${result.https.https_available ? "available" : "unavailable"}; connection: ${result.https.connection.status}; protocol: ${result.https.connection.protocol_version ?? "not negotiated"}; certificate: ${certificate?.status ?? "not presented"}.`,
    );
    if (certificate?.trusted !== null && certificate?.trusted !== undefined) {
      findings.push(`TLS certificate trusted: ${certificate.trusted ? "yes" : "no"}.`);
    }
    if (certificate?.hostname_matches !== null && certificate?.hostname_matches !== undefined) {
      findings.push(`TLS certificate hostname match: ${certificate.hostname_matches ? "yes" : "no"}.`);
    }
    const daysUntilExpiry = certificate?.days_until_expiry;
    if (typeof daysUntilExpiry === "number") {
      findings.push(`TLS certificate expires in ${daysUntilExpiry} day(s).`);
    }
  }

  if (result.redirects) {
    findings.push(
      `Redirect inspection: ${result.redirects.status}; ${result.redirects.redirect_count} redirect(s) checked.`,
    );
    if (result.redirects.final_url) {
      findings.push(`Final destination: ${result.redirects.final_url}`);
    }
    findings.push(
      ...result.redirects.redirects.map(
        (hop) =>
          `Redirect ${hop.status_code} to ${hop.destination_url}: ${hop.destination_validation}${hop.validation_reason ? ` (${hop.validation_reason})` : ""}.`,
      ),
    );
  }

  findings.push(...result.inspectionWarnings);
  return findings;
}
