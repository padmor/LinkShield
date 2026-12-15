"use client";

import { useState } from "react";

// Keep the scanner entry controls visible while showing the approved loading view.
export function ScannerBar() {
  const [checkType, setCheckType] = useState("link");
  const [isScanning, setIsScanning] = useState(false);

  return (
    <div className="w-full">
      <form
        aria-label="Choose a security check"
        className="flex min-h-16 w-full flex-col gap-2 rounded-xl border border-slate-300 bg-white p-2 shadow-sm sm:flex-row sm:items-center sm:gap-3"
        onSubmit={(event) => {
          // Show the approved loading design; real scan requests need API integration.
          event.preventDefault();
          setIsScanning(true);
        }}
      >
        <label htmlFor="scanner-url" className="sr-only">
          Website URL
        </label>
        <input
          id="scanner-url"
          name="url"
          type="url"
          inputMode="url"
          autoComplete="url"
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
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

      {isScanning && (
        <section
          aria-live="polite"
          aria-busy="true"
          className="flex min-h-[23rem] flex-col items-center justify-center px-5 py-14 text-center"
        >
          <div
            aria-hidden="true"
            className="h-24 w-24 animate-spin rounded-full border-[7px] border-slate-300 border-t-slate-900"
          />
          <h2 className="mt-7 text-2xl font-semibold tracking-tight text-slate-950 sm:text-3xl">
            Scanning Your Link...
          </h2>
          <p className="mt-3 text-base text-slate-700 sm:text-xl">
            Please wait while we analyse the security of this website.
          </p>
        </section>
      )}
    </div>
  );
}
