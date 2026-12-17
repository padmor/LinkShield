"use client";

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
  errorMessage?: string;
  inspectionNotice?: string;
  hasFindings?: boolean;
};

// Use cautious wording: an automated result is never a guarantee of safety.
const panelContent = {
  safe: {
    title: "No major warning signs found",
    message: "We did not find major reasons to avoid this website.",
    icon: Check,
    tone: "green",
  },
  warning: {
    title: "Be careful",
    message: "Some things about this website may not be safe.",
    icon: AlertTriangle,
    tone: "amber",
  },
  inconclusive: {
    title: "Could not check",
    message: "We could not check this website properly. Please try again later.",
    icon: Info,
    tone: "amber",
  },
  dangerous: {
    title: "Dangerous",
    message: "Do not open this website. We found a serious warning sign.",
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

// Match every score range to a short warning that is easy to understand.
function getScoreContent(score: number) {
  if (score <= 10) {
    return { title: "Very dangerous", message: "Do not open this website.", icon: ShieldX, tone: "red" as const };
  }
  if (score <= 20) {
    return { title: "Extremely dangerous", message: "Stay away from this website.", icon: ShieldX, tone: "red" as const };
  }
  if (score <= 30) {
    return { title: "Highly dangerous", message: "Do not share any information on this website.", icon: ShieldX, tone: "red" as const };
  }
  if (score <= 40) {
    return { title: "Dangerous", message: "This website has serious warning signs.", icon: ShieldX, tone: "red" as const };
  }
  if (score <= 50) {
    return { title: "Very risky", message: "Avoid entering personal details on this website.", icon: AlertTriangle, tone: "amber" as const };
  }
  if (score <= 60) {
    return { title: "Risky", message: "Be careful before continuing.", icon: AlertTriangle, tone: "amber" as const };
  }
  if (score <= 70) {
    return { title: "Caution", message: "Some concerns remain. Be careful before continuing.", icon: AlertTriangle, tone: "amber" as const };
  }
  if (score <= 80) {
    return { title: "Low risk", message: "No major warning signs were found, but stay alert.", icon: Info, tone: "amber" as const };
  }
  if (score <= 90) {
    return { title: "Safe", message: "Our checks found no major warning signs.", icon: Check, tone: "green" as const };
  }
  return {
    title: "Very safe",
    message: "Our checks found very few or no warning signs. No website can be guaranteed safe.",
    icon: Check,
    tone: "green" as const,
  };
}

// Render loading, input errors, or a result supplied by the scanner flow.
export function ScanStatePanel({
  state,
  website,
  score,
  errorMessage,
  inspectionNotice,
  hasFindings = false,
}: ScanStatePanelProps) {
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

  // Use plain language for link results, based on the returned score.
  const scoreContent =
    typeof score === "number" ? getScoreContent(score) : null;
  const seriousWarningContent = {
    title: "Dangerous",
    message: "Do not open this website. We found a serious warning sign.",
    icon: ShieldX,
    tone: "red" as const,
  };
  const content =
    state === "dangerous"
      ? scoreContent && typeof score === "number" && score <= 40
        ? scoreContent
        : seriousWarningContent
      : state === "inconclusive"
        ? panelContent.inconclusive
        : state.startsWith("password-")
          ? panelContent[state as keyof typeof panelContent]
          : state === "warning" && hasFindings
            ? panelContent.warning
            : scoreContent ?? panelContent[state as keyof typeof panelContent];
  // Do not call a partially inspected site safe, even when no warnings were found.
  const displayContent =
    (state === "safe" || state === "warning") && !hasFindings && inspectionNotice
      ? {
          title: "Checks partly completed",
          message: "No major warning signs were found in the checks that completed.",
          icon: Info,
          tone: "amber" as const,
        }
      : content;
  const Icon = displayContent.icon;
  const toneClasses = {
    green: {
      panel: "border-green-100 bg-green-50",
      icon: "bg-green-600 text-white",
      title: "text-green-950",
      score: "bg-green-100 text-green-900",
    },
    amber: {
      panel: "border-amber-100 bg-amber-50",
      icon: "bg-amber-500 text-white",
      title: "text-amber-950",
      score: "bg-amber-100 text-amber-950",
    },
    red: {
      panel: "border-red-100 bg-red-50",
      icon: "bg-red-600 text-white",
      title: "text-red-950",
      score: "bg-red-100 text-red-900",
    },
  }[displayContent.tone];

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
        {displayContent.title}
      </h2>
      <p className="mt-2 text-sm text-slate-700 sm:text-base">{displayContent.message}</p>
      {inspectionNotice && (
        <p className="mt-2 text-sm font-medium text-amber-900">{inspectionNotice}</p>
      )}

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

      <p className="mt-4 text-xs text-slate-600">
        No website is guaranteed to be safe.
      </p>
    </section>
  );
}
