"use client";

import { useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Check,
  Info,
  Link2,
  LoaderCircle,
  LockKeyhole,
  ShieldX,
} from "lucide-react";

// Keep every scanner status in one reusable, accessible result component.
export type ScanPanelState =
  | "loading"
  | "safe"
  | "warning"
  | "inconclusive"
  | "dangerous"
  | "password-safe"
  | "password-warning"
  | "password-danger"
  | "failed"
  | "invalid-url"
  | "empty";

type ScanStatePanelProps = {
  state: ScanPanelState;
  website?: string;
  score?: number | null;
  findings?: string[];
  advice?: string;
  errorMessage?: string;
};

// Use cautious wording: an automated result is never a guarantee of safety.
const panelContent = {
  safe: {
    title: "No Obvious Threats Found",
    message: "The checks completed did not identify obvious phishing indicators.",
    icon: Check,
    tone: "green",
  },
  warning: {
    title: "Proceed with Caution",
    message: "The scan found indicators that deserve review before you continue.",
    icon: AlertTriangle,
    tone: "amber",
  },
  inconclusive: {
    title: "Scan Was Inconclusive",
    message: "There was not enough reliable information to complete the assessment.",
    icon: Info,
    tone: "amber",
  },
  dangerous: {
    title: "This Link Looks Risky",
    message: "The scan found high-risk indicators associated with this link.",
    icon: ShieldX,
    tone: "red",
  },
  "password-safe": {
    title: "No Obvious Password Risks",
    message: "The checks we could observe did not find clear password security issues.",
    icon: LockKeyhole,
    tone: "green",
  },
  "password-warning": {
    title: "Password Security Needs Attention",
    message: "We found password security concerns worth reviewing.",
    icon: AlertTriangle,
    tone: "amber",
  },
  "password-danger": {
    title: "Serious Password Security Risk",
    message: "The website may expose users to serious password security risks.",
    icon: ShieldX,
    tone: "red",
  },
} as const;

// Render loading, input errors, or a result supplied by the scanner flow.
export function ScanStatePanel({
  state,
  website,
  score,
  findings = [],
  advice,
  errorMessage,
}: ScanStatePanelProps) {
  const [detailsOpen, setDetailsOpen] = useState(false);

  // Show the loading screen while the real API requests are in progress.
  if (state === "loading") {
    return (
      <section
        aria-live="polite"
        aria-busy="true"
        className="flex min-h-[16.5rem] flex-col items-center justify-center rounded-xl border border-blue-100 bg-blue-50/70 px-5 py-10 text-center"
      >
        <LoaderCircle
          aria-hidden="true"
          className="h-14 w-14 animate-spin text-blue-600 motion-reduce:animate-none"
          strokeWidth={2.5}
        />
        <h2 className="mt-5 text-2xl font-semibold tracking-tight text-slate-950">
          Scanning Your Link...
        </h2>
        <p className="mt-2 max-w-md text-sm text-slate-700 sm:text-base">
          Please wait while we validate the address and inspect its security indicators.
        </p>
      </section>
    );
  }

  // Keep empty input and API validation feedback distinct from scan outcomes.
  if (state === "empty" || state === "invalid-url" || state === "failed") {
    const errorContent = {
      empty: {
        title: "Please Enter a URL",
        message: "Type or paste a website link to start scanning.",
        icon: Link2,
        action: "Enter a website address above and try again.",
      },
      "invalid-url": {
        title: "Invalid URL",
        message: "Please enter a valid website link, such as https://example.com.",
        icon: Info,
        action: "Check the address and try again.",
      },
      failed: {
        title: "Scan Failed",
        message: errorMessage ?? "We could not complete the scan.",
        icon: AlertCircle,
        action: "Please try again in a moment.",
      },
    } as const;
    const content = errorContent[state];
    const Icon = content.icon;

    return (
      <section
        role="status"
        className="flex min-h-[16.5rem] flex-col items-center justify-center rounded-xl border border-blue-100 bg-blue-50/70 px-5 py-10 text-center"
      >
        <Icon aria-hidden="true" className="h-12 w-12 text-slate-800" strokeWidth={1.8} />
        <h2 className="mt-4 text-xl font-semibold text-slate-950">{content.title}</h2>
        <p className="mt-2 max-w-md text-sm text-slate-700">{content.message}</p>
        <p className="mt-1 text-sm text-slate-600">{content.action}</p>
      </section>
    );
  }

  // Apply the colour and icon that match the selected report outcome.
  const content = panelContent[state];
  const Icon = content.icon;
  const toneClasses = {
    green: {
      panel: "border-green-100 bg-green-50",
      icon: "bg-green-600 text-white",
      title: "text-green-950",
      score: "bg-green-100 text-green-900",
      divider: "border-green-200",
    },
    amber: {
      panel: "border-amber-100 bg-amber-50",
      icon: "bg-amber-500 text-white",
      title: "text-amber-950",
      score: "bg-amber-100 text-amber-950",
      divider: "border-amber-200",
    },
    red: {
      panel: "border-red-100 bg-red-50",
      icon: "bg-red-600 text-white",
      title: "text-red-950",
      score: "bg-red-100 text-red-900",
      divider: "border-red-200",
    },
  }[content.tone];

  return (
    <section
      aria-labelledby="scan-result-title"
      className={`rounded-xl border px-5 py-7 text-center sm:px-8 ${toneClasses.panel}`}
    >
      <div className={`mx-auto flex h-14 w-14 items-center justify-center rounded-full ${toneClasses.icon}`}>
        <Icon aria-hidden="true" className="h-8 w-8" strokeWidth={2.5} />
      </div>

      <h2
        id="scan-result-title"
        className={`mt-4 text-xl font-semibold tracking-tight sm:text-2xl ${toneClasses.title}`}
      >
        {content.title}
      </h2>
      <p className="mt-2 text-sm text-slate-700 sm:text-base">{content.message}</p>

      {typeof score === "number" && (
        <p className={`mx-auto mt-4 inline-flex rounded-lg px-4 py-2 text-lg font-semibold tabular-nums ${toneClasses.score}`}>
          {score} / 100
        </p>
      )}

      {website && (
        <p className="mt-4 break-all text-sm text-slate-700">
          <span className="font-semibold text-slate-900">Website:</span> {website}
        </p>
      )}

      {(findings.length > 0 || advice) && (
        <div className={`mt-5 border-t pt-4 text-left ${toneClasses.divider}`}>
          <button
            type="button"
            aria-expanded={detailsOpen}
            onClick={() => setDetailsOpen((open) => !open)}
            className="mx-auto flex min-h-11 items-center gap-2 rounded-md px-3 text-sm font-semibold text-slate-900 hover:bg-white/60 focus-visible:outline"
          >
            {detailsOpen ? "Hide Details" : "View Details"}
            <span aria-hidden="true">{detailsOpen ? "−" : "+"}</span>
          </button>

          {detailsOpen && (
            <div className="mt-3 space-y-3 text-sm text-slate-800">
              {findings.length > 0 && (
                <ul className="list-disc space-y-2 pl-5">
                  {findings.map((finding, index) => (
                    <li key={`${index}-${finding}`}>{finding}</li>
                  ))}
                </ul>
              )}
              {advice && (
                <p>
                  <span className="font-semibold">Our Advice:</span> {advice}
                </p>
              )}
            </div>
          )}
        </div>
      )}

      <p className="mt-4 text-xs text-slate-600">
        Automated checks cannot guarantee that a website is safe.
      </p>
    </section>
  );
}
