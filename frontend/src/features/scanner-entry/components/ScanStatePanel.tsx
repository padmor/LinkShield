"use client";

import { useEffect, useState } from "react";
import {
  AlertCircle, AlertTriangle, Check, Info, Link2, LoaderCircle,
  LockKeyhole, ShieldX,
} from "lucide-react";

export type ScanPanelState =
  | "loading" | "safe" | "warning" | "inconclusive" | "dangerous"
  | "password-safe" | "password-warning" | "password-danger"
  | "failed" | "invalid-url" | "empty";

type ScanStatePanelProps = {
  state: ScanPanelState;
  website?: string;
  riskScore?: number | null;
  riskLevel?: "low" | "moderate" | "high" | "critical" | "unknown";
  scoreConfidence?: "low" | "medium" | "high" | "unknown";
  errorMessage?: string;
  inspectionNotice?: string;
  inspectionCoverage?: "complete" | "partial" | "limited";
};

const panelContent = {
  inconclusive: {
    title: "Could not check",
    message: "We could not check this website properly. Please try again later.",
    icon: Info,
    tone: "amber",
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

function getRiskContent(riskLevel: ScanStatePanelProps["riskLevel"]) {
  if (riskLevel === "critical") {
    return {
      title: "Dangerous",
      message: "A verified threat or several strong warning signs were found. Do not enter personal information or make payments on this website.",
      icon: ShieldX,
      tone: "red" as const,
    };
  }
  if (riskLevel === "high") {
    return {
      title: "High risk",
      message: "Strong security indicators were found. Do not enter personal information.",
      icon: ShieldX,
      tone: "red" as const,
    };
  }
  if (riskLevel === "moderate") {
    return {
      title: "Moderate risk",
      message: "Some security indicators need review before you continue.",
      icon: AlertTriangle,
      tone: "amber" as const,
    };
  }
  return {
    title: "Low risk indicators",
    message: "No supported phishing indicators were found in the checks that completed.",
    icon: Check,
    tone: "green" as const,
  };
}

const loadingMessages = [
  "Checking whether the website can be reached",
  "Checking whether the website looks genuine",
  "Looking for signs of online scams",
  "Checking for suspicious website activity",
  "Reviewing the information available on the website",
  "Preparing your security results",
];

export function ScanStatePanel({
  state, website, riskScore, riskLevel, scoreConfidence,
  errorMessage, inspectionNotice, inspectionCoverage,
}: ScanStatePanelProps) {
  const [loadingMessageIndex, setLoadingMessageIndex] = useState(0);

  // Rotate plain language updates while the website scan is still running.
  useEffect(() => {
    if (state !== "loading") {
      setLoadingMessageIndex(0);
      return;
    }

    setLoadingMessageIndex(0);
    const intervalId = window.setInterval(() => {
      setLoadingMessageIndex((currentIndex) => (currentIndex + 1) % loadingMessages.length);
    }, 3000);

    return () => window.clearInterval(intervalId);
  }, [state]);

  if (state === "loading") {
    return (
      <section aria-live="polite" aria-busy="true" className="flex min-h-[16.5rem] flex-col items-center justify-center rounded-xl border border-blue-100 bg-blue-50/70 px-5 py-10 text-center">
        <LoaderCircle aria-hidden="true" className="h-14 w-14 animate-spin text-blue-600 motion-reduce:animate-none" strokeWidth={2.5} />
        <h2 className="mt-5 text-2xl font-semibold tracking-tight text-slate-950">Scanning Your Link...</h2>
        <p className="mt-2 max-w-md text-sm text-slate-700 sm:text-base" aria-live="polite">{loadingMessages[loadingMessageIndex]}</p>
      </section>
    );
  }

  if (state === "empty" || state === "invalid-url" || state === "failed") {
    const errorContent = {
      empty: { title: "Please Enter a URL", message: "Type or paste a website link to start scanning.", icon: Link2, action: "Enter a website address above and try again." },
      "invalid-url": { title: "Invalid URL", message: "Please enter a valid website link, such as https://example.com.", icon: Info, action: "Check the address and try again." },
      failed: { title: "Scan Failed", message: errorMessage ?? "We could not complete the scan.", icon: AlertCircle, action: "Please try again in a moment." },
    } as const;
    const content = errorContent[state];
    const Icon = content.icon;
    return (
      <section role="status" className="flex min-h-[16.5rem] flex-col items-center justify-center rounded-xl border border-blue-100 bg-blue-50/70 px-5 py-10 text-center">
        <Icon aria-hidden="true" className="h-12 w-12 text-slate-800" strokeWidth={1.8} />
        <h2 className="mt-4 text-xl font-semibold text-slate-950">{content.title}</h2>
        <p className="mt-2 max-w-md text-sm text-slate-700">{content.message}</p>
        <p className="mt-1 text-sm text-slate-600">{content.action}</p>
      </section>
    );
  }

  const requiredChecksIncomplete = inspectionCoverage !== "complete";
  const baseContent = state.startsWith("password-")
    ? panelContent[state as keyof typeof panelContent]
    : state === "inconclusive"
      ? panelContent.inconclusive
      : state === "warning" && riskLevel === "low"
        ? {
            title: "Minor warning signs",
            message: "A small number of low risk indicators were found. This does not confirm that the website is malicious.",
            icon: AlertTriangle,
            tone: "amber" as const,
          }
        : getRiskContent(riskLevel);
  // Missing required evidence must not be presented as a complete safety assessment.
  const content = state === "safe" && requiredChecksIncomplete
    ? {
        title: "Assessment incomplete",
        message: "Not all required security checks could be completed. We cannot confirm this website is safe.",
        icon: Info,
        tone: "amber" as const,
      }
    : baseContent;
  const Icon = content.icon;
  const toneClasses = {
    green: { panel: "border-green-100 bg-green-50", icon: "bg-green-600 text-white", title: "text-green-950", score: "text-green-700" },
    amber: { panel: "border-amber-100 bg-amber-50", icon: "bg-amber-500 text-white", title: "text-amber-950", score: "text-amber-700" },
    red: { panel: "border-red-100 bg-red-50", icon: "bg-red-600 text-white", title: "text-red-950", score: "text-red-700" },
  }[content.tone];

  // The API continues to report risk. Convert it only for the user-facing safety percentage.
  const safetyScore = typeof riskScore === "number" && !requiredChecksIncomplete
    ? Math.max(0, Math.min(100, 100 - riskScore))
    : null;

  return (
    <section aria-labelledby="scan-result-title" className={`rounded-xl border px-5 py-7 text-center sm:px-8 ${toneClasses.panel}`}>
      <div className={`mx-auto flex h-14 w-14 items-center justify-center rounded-full ${toneClasses.icon}`}>
        <Icon aria-hidden="true" className="h-8 w-8" strokeWidth={2.5} />
      </div>
      <h2 id="scan-result-title" className={`mt-4 text-xl font-semibold tracking-tight sm:text-2xl ${toneClasses.title}`}>{content.title}</h2>
      {safetyScore !== null && (
        <div className="mt-4">
          <p className={`text-5xl font-bold tabular-nums tracking-tight sm:text-6xl ${toneClasses.score}`}>
            {safetyScore}%
          </p>
          <p className="mt-1 text-sm font-semibold text-slate-800">Website safety score</p>
        </div>
      )}
      <p className="mt-2 text-sm text-slate-700 sm:text-base">{content.message}</p>
      {inspectionNotice && <p className="mt-2 text-sm font-medium text-amber-900">{inspectionNotice}</p>}
      {scoreConfidence && scoreConfidence !== "unknown" && safetyScore !== null && (
        <p className="mt-2 text-sm text-slate-700">Assessment confidence: {scoreConfidence}</p>
      )}
      {website && (
        <p className="mt-4 break-all text-sm text-slate-700">
          <span className="font-semibold text-slate-900">Website:</span> {website}
        </p>
      )}
      {safetyScore !== null && (
        <p className="mt-4 text-xs text-slate-600">A higher score means fewer risk indicators were found. No website is guaranteed to be safe.</p>
      )}
    </section>
  );
}
