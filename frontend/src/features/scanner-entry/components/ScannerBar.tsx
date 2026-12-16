"use client";

import { useState, type FormEvent } from "react";

import {
  ScanStatePanel,
  type ScanPanelState,
} from "@/features/scanner-entry/components/ScanStatePanel";
import { scanUrl, type PhishingScanResponse } from "@/features/link-scanner/api/urlScan";

export function ScannerBar() {
  const [checkType, setCheckType] = useState("link");
  const [websiteUrl, setWebsiteUrl] = useState("");
  const [pasteMessage, setPasteMessage] = useState("");
  const [panelState, setPanelState] = useState<ScanPanelState | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | undefined>();
  const [scanResult, setScanResult] = useState<PhishingScanResponse | null>(null);

  // Read a URL from the clipboard and place it in the scanner input.
  const pasteFromClipboard = async () => {
    try {
      const clipboardText = await navigator.clipboard.readText();

      if (!clipboardText.trim()) {
        setPasteMessage("Your clipboard is empty.");
        return;
      }

      setWebsiteUrl(clipboardText.trim());
      setPanelState(null);
      setScanResult(null);
      setErrorMessage(undefined);
      setPasteMessage("URL pasted.");
    } catch {
      // Clipboard access can be blocked by browser permissions or an insecure context.
      setPasteMessage("Clipboard access unavailable. Paste the URL manually.");
    }
  };

  // Translate the backend's qualitative result into the existing result panel states.
  const getPanelState = (result: PhishingScanResponse): ScanPanelState => {
    if (result.status === "no_obvious_threat") return "safe";
    if (result.status === "inconclusive") return "inconclusive";
    return result.risk_level === "high" ? "dangerous" : "warning";
  };

  // Submit the URL to validation first, then run the real phishing-indicator inspection.
  const handleScan = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();

    const submittedUrl = websiteUrl.trim();
    setErrorMessage(undefined);
    setScanResult(null);
    setPasteMessage("");

    if (!submittedUrl) {
      setPanelState("empty");
      return;
    }

    // Password auditing is a separate approved module and is not connected in this step.
    if (checkType === "password") {
      setPanelState("failed");
      setErrorMessage("Password auditing is not connected yet. Please select Link Security Check.");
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
      setWebsiteUrl(result.url);
      setPanelState(getPanelState(result));
    } catch (error) {
      // Show API validation details when available; otherwise use a safe fallback.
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

  // Present only findings returned by the backend, including their evidence and severity.
  const resultFindings =
    scanResult?.findings.map(
      (finding) =>
        `${finding.severity.toUpperCase()}: ${finding.description} Evidence: ${finding.evidence}`,
    ) ?? [];

  return (
    <div className="w-full">
      <form
        aria-label="Choose a security check"
        className="flex w-full flex-col gap-3"
        onSubmit={handleScan}
      >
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
              setErrorMessage(undefined);
              setScanResult(null);
              // Clear the previous result when a new address is entered.
              setPanelState(null);
            }}
            placeholder="Enter a URL to scan..."
            className="min-h-14 w-full rounded-xl bg-transparent px-4 text-base text-slate-900 outline-none placeholder:text-slate-500 focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-blue-700 disabled:opacity-70"
          />
        </div>

        <div className="flex w-full flex-col gap-2 sm:flex-row sm:items-center">
          <div className="flex min-h-12 flex-1 gap-2">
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

            <button
              type="submit"
              disabled={isScanning}
              className="min-h-12 flex-1 rounded-lg bg-slate-800 px-6 text-sm font-medium text-white transition-colors hover:bg-slate-700 disabled:cursor-wait disabled:opacity-60"
            >
              {isScanning ? "Scanning..." : "Scan"}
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
              setCheckType(event.target.value);
              setPanelState(null);
              setScanResult(null);
              setErrorMessage(undefined);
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
            website={websiteUrl || undefined}
            findings={resultFindings}
            advice={scanResult?.message}
            errorMessage={errorMessage}
          />
        </div>
      )}
    </div>
  );
}
