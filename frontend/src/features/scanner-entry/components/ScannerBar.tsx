"use client";

import { useState } from "react";

import {
  ScanStatePanel,
  type ScanPanelState,
} from "@/features/scanner-entry/components/ScanStatePanel";
import { ResultPreview } from "@/features/scanner-entry/components/ResultPreview";

// Keep the approved scanner controls intact and show the test reports after submission.
export function ScannerBar() {
  const [checkType, setCheckType] = useState("link");
  const [websiteUrl, setWebsiteUrl] = useState("");
  const [panelState, setPanelState] = useState<ScanPanelState | "preview" | null>(null);

  // Disable repeated submissions while the short preview loading state is visible.
  const isScanning = panelState === "loading";

  return (
    <div className="w-full">
      <form
        aria-label="Choose a security check"
        className="flex min-h-16 w-full flex-col gap-2 rounded-xl border border-slate-300 bg-white p-2 shadow-sm sm:flex-row sm:items-center sm:gap-3"
        onSubmit={(event) => {
          event.preventDefault();

          // Show a clear message when the visitor submits an empty address.
          const submittedUrl = websiteUrl.trim();
          if (!submittedUrl) {
            setPanelState("empty");
            return;
          }

          try {
            const parsedUrl = new URL(submittedUrl);
            if (
              !["http:", "https:"].includes(parsedUrl.protocol) ||
              !parsedUrl.hostname.includes(".")
            ) {
              setPanelState("invalid-url");
              return;
            }

            // Normalize the URL, then simulate loading for this frontend-only preview.
            setWebsiteUrl(parsedUrl.toString());
            setPanelState("loading");

            // Reveal all three sample reports after the loading state for visual testing.
            window.setTimeout(() => setPanelState("preview"), 1200);
          } catch {
            setPanelState("invalid-url");
          }
        }}
      >
        <label htmlFor="scanner-url" className="sr-only">
          Website URL
        </label>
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
          onChange={(event) => {
            setWebsiteUrl(event.target.value);
            // Hide the previous preview when the visitor starts a new URL.
            if (panelState !== "loading") setPanelState(null);
          }}
          placeholder="Enter a URL to scan..."
          className="min-h-12 min-w-0 flex-1 rounded-lg border-0 bg-transparent px-3 text-base text-slate-900 outline-none placeholder:text-slate-500 focus-visible:ring-2 focus-visible:ring-blue-700"
        />

        <div className="flex min-h-12 w-full gap-2 sm:w-auto">
          <button
            type="submit"
            disabled={isScanning}
            aria-label={isScanning ? "Scan preview is loading" : "Scan"}
            className="min-h-12 flex-1 rounded-lg bg-slate-800 px-6 text-sm font-medium text-white opacity-60 disabled:cursor-wait sm:flex-none"
          >
            Scan
          </button>

          <label htmlFor="scanner-type" className="sr-only">
            Security check type
          </label>
          <select
            id="scanner-type"
            value={checkType}
            onChange={(event) => {
              setCheckType(event.target.value);
              if (panelState !== "loading") setPanelState(null);
            }}
            disabled={isScanning}
            className="min-h-12 min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-800 outline-none focus-visible:ring-2 focus-visible:ring-blue-700 sm:w-48 sm:flex-none"
          >
            <option value="link">Link Security Check</option>
            <option value="password">Plain Password Security Check</option>
          </select>
        </div>
      </form>

      {panelState === "loading" && (
        <div className="mt-4">
          <ScanStatePanel state="loading" website={websiteUrl || undefined} />
        </div>
      )}

      {panelState === "empty" ||
      panelState === "invalid-url" ||
      panelState === "failed" ? (
        <div className="mt-4">
          <ScanStatePanel state={panelState} website={websiteUrl || undefined} />
        </div>
      ) : null}

      {panelState === "preview" && (
        <ResultPreview />
      )}
    </div>
  );
}
