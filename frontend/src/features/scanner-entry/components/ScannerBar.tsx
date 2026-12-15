"use client";

import { useState } from "react";

import {
  ScanStatePanel,
  type ScanPanelState,
} from "@/features/scanner-entry/components/ScanStatePanel";

// Keep the scanner entry controls in place while its state changes below them.
export function ScannerBar() {
  const [checkType, setCheckType] = useState("link");
  const [websiteUrl, setWebsiteUrl] = useState("");
  const [panelState, setPanelState] = useState<ScanPanelState | null>(null);

  // A loading preview is shown until the scanner API is connected in a later step.
  const isScanning = panelState === "loading";

  return (
    <div className="w-full">
      <form
        aria-label="Choose a security check"
        className="flex min-h-16 w-full flex-col gap-2 rounded-xl border border-slate-300 bg-white p-2 shadow-sm sm:flex-row sm:items-center sm:gap-3"
        onSubmit={(event) => {
          event.preventDefault();

          // Give empty and malformed addresses a clear message instead of a browser error.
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

            // Keep the normalized address for the eventual real scan response.
            setWebsiteUrl(parsedUrl.toString());
            // Display the approved loading design; no scan request is sent yet.
            setPanelState("loading");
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
            // Clear old feedback as soon as the visitor edits the address.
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
            onChange={(event) => setCheckType(event.target.value)}
            disabled={isScanning}
            className="min-h-12 min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-800 outline-none focus-visible:ring-2 focus-visible:ring-blue-700 sm:w-48 sm:flex-none"
          >
            <option value="link">Link Security Check</option>
            <option value="password">Plain Password Security Check</option>
          </select>
        </div>
      </form>

      {panelState && (
        <div className="mt-4">
          <ScanStatePanel
            state={panelState}
            website={websiteUrl || undefined}
          />
        </div>
      )}
    </div>
  );
}
