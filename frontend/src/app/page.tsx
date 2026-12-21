import { SiteNavigation } from "@/components/SiteNavigation";
import { ScannerBar } from "@/features/scanner-entry/components/ScannerBar";

// Keep the homepage focused on the approved scanner interface.
export default function HomePage() {
  return (
    <>
      <a
        href="#main-content"
        className="sr-only fixed left-4 top-4 z-50 rounded-md bg-blue-700 px-4 py-3 font-semibold text-white focus:not-sr-only"
      >
        Skip to content
      </a>

      <SiteNavigation />

      <main id="main-content" className="min-h-[calc(100vh-4.5rem)] bg-white">
        <section
          aria-labelledby="page-title"
          className="mx-auto flex w-full max-w-6xl flex-col items-center px-5 pb-20 pt-20 sm:px-8 sm:pt-24"
        >
          <h1
            id="page-title"
            className="flex items-center justify-center gap-3 text-center text-5xl font-semibold tracking-tight text-slate-950 sm:text-6xl"
          >
            {/* Reuse the approved shield-and-lock mark beside the main title. */}
            <svg
              aria-hidden="true"
              viewBox="0 0 40 40"
              className="h-14 w-14 shrink-0 sm:h-16 sm:w-16"
              fill="none"
            >
              <path
                d="M20 3.5 34 9v10.2c0 8.2-5.7 14.1-14 17.3C11.7 33.3 6 27.4 6 19.2V9l14-5.5Z"
                fill="#2563EB"
                stroke="#93C5FD"
                strokeWidth="1.5"
                strokeLinejoin="round"
              />
              <rect
                x="13.5"
                y="18"
                width="13"
                height="10"
                rx="2"
                fill="white"
              />
              <path
                d="M16.5 18v-3a3.5 3.5 0 0 1 7 0v3"
                stroke="white"
                strokeWidth="2.5"
                strokeLinecap="round"
              />
              <circle cx="20" cy="23" r="1.3" fill="#2563EB" />
            </svg>

            <span>LinkShield</span>
          </h1>

          <div className="mt-16 w-full">
            <ScannerBar />
          </div>
        </section>

        <div aria-hidden="true" className="min-h-48 w-full bg-slate-100" />
      </main>
    </>
  );
}
