"use client";

import { useState } from "react";

import {
  ScanStatePanel,
  type ScanPanelState,
} from "@/features/scanner-entry/components/ScanStatePanel";

// Simulate the three report outcomes so the interface can be reviewed before API integration.
type DemoResultState = "dangerous" | "warning" | "safe" | "password-danger";

export function ScannerBar() {
  const [checkType, setCheckType] = useState("link");
  const [websiteUrl, setWebsiteUrl] = useState("");
  const [pasteMessage, setPasteMessage] = useState("");
  const [panelState, setPanelState] = useState<ScanPanelState | DemoResultState | null>(null);

  // Keep the controls disabled while the test sequence moves through its result states.
  const isTesting =
    panelState === "loading" ||
    panelState === "dangerous" ||
    panelState === "password-danger" ||
    panelState === "warning" ||
    panelState === "password-warning";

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
      setPasteMessage("URL pasted.");
    } catch {
      // Clipboard access can be blocked by browser permissions or an insecure context.
      setPasteMessage("Clipboard access unavailable. Paste the URL manually.");
    }
  };

  // Start a visual-only sequence: red first, yellow second, and green last.
  const startTestSequence = (normalizedUrl: string) => {
    setWebsiteUrl(normalizedUrl);
    setPanelState("loading");

    window.setTimeout(() => {
      setPanelState(checkType === "password" ? "password-danger" : "dangerous");

      window.setTimeout(() => {
        setPanelState(checkType === "password" ? "password-warning" : "warning");

        window.setTimeout(() => {
          setPanelState(checkType === "password" ? "password-safe" : "safe");
        }, 2400);
      }, 2400);
    }, 1200);
  };

  // Resolve the displayed result details from the current simulated state.
  const getResultDetails = () => {
    if (panelState === "dangerous" || panelState === "password-danger") {
      return {
        score: 20,
        findings: [
          "A high-risk security warning was found.",
          "Some website behaviour needs careful review.",
          "Avoid sharing personal information until this is checked.",
        ],
        advice: "Do not enter sensitive information on this website.",
      };
    }

    if (panelState === "warning" || panelState === "password-warning") {
      return {
        score: 60,
        findings: [
          "Some security checks need attention.",
          "We could not confirm every safety detail.",
          "Review the warnings before continuing.",
        ],
        advice: "Proceed carefully until the concerns are resolved.",
      };
    }

    return {
      score: 85,
      findings: [
        "No major warning signs were found.",
        "The website passed the security checks completed.",
      ],
      advice: "Stay alert and check the website address before sharing information.",
    };
  };

  const isResultState =
    panelState === "dangerous" ||
    panelState === "password-danger" ||
    panelState === "warning" ||
    panelState === "password-warning" ||
    panelState === "safe" ||
    panelState === "password-safe";

  const resultDetails = isResultState ? getResultDetails() : null;
  // Pass the exact result state through so password checks keep their own wording.
  const displayState: ScanPanelState | null = panelState;

  return (
    <div className="w-full">
      <form
        aria-label="Choose a security check"
        className="flex w-full flex-col gap-3"
        onSubmit={(event) => {
          event.preventDefault();

          // Give empty or malformed addresses clear feedback before starting the preview.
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

            startTestSequence(parsedUrl.toString());
          } catch {
            setPanelState("invalid-url");
          }
        }}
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
            disabled={isTesting}
            onChange={(event) => {
              setWebsiteUrl(event.target.value);
              setPasteMessage("");
              // Clear the previous result when a new address is entered.
              setPanelState(null);
            }}
            placeholder="Enter a URL to scan..."
            className="min-h-14 w-full rounded-xl bg-transparent px-4 text-base text-slate-900 outline-none placeholder:text-slate-500 focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-blue-700 disabled:opacity-70"
          />
        </div>

        <div className="flex w-full flex-col gap-2 sm:flex-row sm:items-center">
          <div className="flex min-h-12 gap-2">
            <button
              type="button"
              onClick={pasteFromClipboard}
              disabled={isTesting}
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
              disabled={isTesting}
              className="min-h-12 flex-1 rounded-lg bg-slate-800 px-6 text-sm font-medium text-white transition-colors hover:bg-slate-700 disabled:cursor-wait disabled:opacity-60 sm:flex-none"
            >
              Scan
            </button>
          </div>

          <label htmlFor="scanner-type" className="sr-only">
            Security check type
          </label>
          <select
            id="scanner-type"
            value={checkType}
            disabled={isTesting}
            onChange={(event) => {
              setCheckType(event.target.value);
              setPanelState(null);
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

      {displayState && (
        <div className="mt-4">
          <ScanStatePanel
            state={displayState}
            website={websiteUrl || undefined}
            score={resultDetails?.score}
            findings={resultDetails?.findings}
            advice={resultDetails?.advice}
          />
        </div>
      )}
    </div>
  );
}
