"use client";

import { useState } from "react";
import { AlertTriangle, Check, ChevronDown, ShieldX } from "lucide-react";

// These sample reports are only for demonstrating the three possible result styles.
const previewReports = [
  {
    key: "safe",
    title: "This Link Looks Safe",
    message: "No obvious security warning signs were found.",
    score: 100,
    website: "example.com",
    tone: "green",
    icon: Check,
    findings: [
      "HTTPS connection is available",
      "No phishing signs in this example",
      "No suspicious redirects in this example",
    ],
  },
  {
    key: "warning",
    title: "Proceed with Caution",
    message: "Some things may need your attention.",
    score: 68,
    website: "example.com",
    tone: "amber",
    icon: AlertTriangle,
    findings: [
      "Some website details need review",
      "A few security checks are inconclusive",
      "Only continue if you trust this website",
    ],
  },
  {
    key: "risky",
    title: "This Link Looks Risky",
    message: "This example shows signs of a potentially unsafe link.",
    score: 22,
    website: "example.com",
    tone: "red",
    icon: ShieldX,
    findings: [
      "Phishing warning signs detected in this example",
      "Suspicious website behaviour",
      "Avoid entering personal information",
    ],
  },
] as const;

// Keep the visual treatment consistent with the approved green, yellow, and red designs.
const toneClasses = {
  green: {
    card: "border-green-200 bg-green-50",
    icon: "bg-green-600 text-white",
    title: "text-green-900",
    score: "bg-green-100 text-green-900",
    divider: "border-green-200",
    bullet: "bg-green-600",
  },
  amber: {
    card: "border-amber-200 bg-amber-50",
    icon: "bg-amber-500 text-white",
    title: "text-amber-950",
    score: "bg-amber-100 text-amber-950",
    divider: "border-amber-200",
    bullet: "bg-amber-500",
  },
  red: {
    card: "border-red-200 bg-red-50",
    icon: "bg-red-600 text-white",
    title: "text-red-900",
    score: "bg-red-100 text-red-900",
    divider: "border-red-200",
    bullet: "bg-red-600",
  },
} as const;

// Display all three example reports in one row after the user starts a test scan.
export function ResultPreview() {
  const [expandedReport, setExpandedReport] = useState<string | null>(null);

  return (
    <section aria-labelledby="result-preview-title" className="mt-4 w-full">
      <div className="mb-4 flex flex-col gap-1 text-center sm:flex-row sm:items-end sm:justify-between sm:text-left">
        <div>
          <h2 id="result-preview-title" className="text-lg font-semibold text-slate-950">
            Scan Result Preview
          </h2>
          <p className="text-sm text-slate-600">
            These examples show the different results a scan may return.
          </p>
        </div>
        <span className="self-center rounded-full bg-blue-50 px-3 py-1 text-xs font-medium text-blue-800 sm:self-auto">
          Testing only · Sample results
        </span>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        {previewReports.map((report) => {
          const Icon = report.icon;
          const styles = toneClasses[report.tone];
          const isExpanded = expandedReport === report.key;

          return (
            <article
              key={report.key}
              className={`flex min-w-0 flex-col rounded-xl border p-4 text-center sm:p-5 ${styles.card}`}
            >
              <div className={`mx-auto flex h-14 w-14 items-center justify-center rounded-full ${styles.icon}`}>
                <Icon aria-hidden="true" className="h-8 w-8" strokeWidth={2.5} />
              </div>

              <h3 className={`mt-4 text-lg font-semibold tracking-tight ${styles.title}`}>
                {report.title}
              </h3>
              <p className="mt-2 min-h-10 text-sm text-slate-700">{report.message}</p>

              <p className={`mx-auto mt-4 rounded-full px-4 py-2 text-xl font-bold tabular-nums ${styles.score}`}>
                {report.score} / 100
              </p>

              <p className="mt-4 break-all text-sm font-semibold text-slate-900">
                Website: {report.website}
              </p>

              <div className={`mt-4 border-t pt-3 ${styles.divider}`}>
                <button
                  type="button"
                  aria-expanded={isExpanded}
                  onClick={() => setExpandedReport(isExpanded ? null : report.key)}
                  className="mx-auto flex min-h-11 items-center gap-2 rounded-md px-3 text-sm font-semibold text-slate-900 hover:bg-white/60 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-800"
                >
                  {isExpanded ? "Hide Details" : "View Details"}
                  <ChevronDown
                    aria-hidden="true"
                    className={`h-4 w-4 transition-transform motion-reduce:transition-none ${isExpanded ? "rotate-180" : ""}`}
                  />
                </button>

                {isExpanded && (
                  <ul className="mt-3 space-y-2 text-left text-sm text-slate-800">
                    {report.findings.map((finding) => (
                      <li key={finding} className="flex items-start gap-2">
                        <span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${styles.bullet}`} />
                        <span>{finding}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </article>
          );
        })}
      </div>

      <p className="mt-4 rounded-lg border border-blue-200 bg-blue-50 px-4 py-3 text-sm text-blue-950">
        These are sample reports for preview only. They are not results from a real website scan.
      </p>
    </section>
  );
}
