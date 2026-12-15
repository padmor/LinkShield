"use client";

import { useState } from "react";

// One shared URL field lets visitors choose which LinkShield check to use.
export function ScannerBar() {
  const [checkType, setCheckType] = useState("link");

  return (
    <form
      aria-label="Choose a security check"
      className="flex min-h-16 w-full flex-col gap-2 rounded-xl border border-slate-300 bg-white p-2 shadow-sm sm:flex-row sm:items-center sm:gap-3"
      onSubmit={(event) => event.preventDefault()}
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
          type="button"
          disabled
          aria-label="Scan. Scanner connection is not ready yet."
          className="min-h-12 flex-1 rounded-lg bg-slate-800 px-6 text-sm font-medium text-white opacity-60 sm:flex-none"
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
          className="min-h-12 min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 text-sm text-slate-800 outline-none focus-visible:ring-2 focus-visible:ring-blue-700 sm:w-48 sm:flex-none"
        >
          <option value="link">Link Security Check</option>
          <option value="password">Plain Password Security Check</option>
        </select>
      </div>
    </form>
  );
}
