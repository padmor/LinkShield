import { LinkScannerPanel } from "@/features/link-scanner/components/LinkScannerPanel";
import { PasswordCheckerPanel } from "@/features/password-checker/components/PasswordCheckerPanel";

// The homepage introduces LinkShield and gives visitors a direct route to either check.
export default function HomePage() {
  return (
    <main id="main-content" className="min-h-screen px-5 pb-10 pt-5 sm:px-8 sm:pt-7">
      <div className="mx-auto max-w-6xl">
        {/* Keep navigation focused on the brand and the primary task. */}
        <header className="mx-auto flex max-w-5xl items-center justify-between gap-4">
          <a href="/" aria-label="LinkShield home" className="group flex min-h-11 items-center gap-3 rounded-xl">
            <span
              className="flex size-10 items-center justify-center rounded-xl bg-[#123d35] text-[#62d8b7]"
              aria-hidden="true"
            >
              <svg viewBox="0 0 24 24" className="size-5" fill="none" stroke="currentColor" strokeWidth="1.8">
                <path d="M12 2.8 19 5v5.4c0 4.8-2.9 8.6-7 10.8-4.1-2.2-7-6-7-10.8V5l7-2.2Z" strokeLinejoin="round" />
                <path d="m9 12 2 2 4-4" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </span>
            <span className="text-base font-semibold tracking-tight text-white">LinkShield</span>
          </a>

          <nav aria-label="Main navigation" className="flex items-center gap-3">
            <a
              href="#security-checks"
              className="inline-flex min-h-11 items-center rounded-full px-4 text-sm font-medium text-[#d0d0d0] transition-colors hover:bg-[#272727] hover:text-white"
            >
              Security checks
            </a>
            <span className="hidden rounded-full border border-[#343434] bg-[#1f1f1f] px-3 py-2 text-xs font-medium text-[#b8b8b8] sm:inline-flex">
              No account required
            </span>
          </nav>
        </header>

        {/* Outcome-led hero explains the value before presenting the two tools. */}
        <section aria-labelledby="hero-title" className="mx-auto max-w-5xl pb-14 pt-16 sm:pb-16 sm:pt-24">
          <div className="max-w-[680px]">
            <p className="mb-5 inline-flex min-h-8 items-center gap-2 rounded-full border border-[#31574e] bg-[#123d35]/50 px-3 py-1.5 text-xs font-semibold tracking-wide text-[#8de5cc]">
              <span className="size-1.5 rounded-full bg-[#62d8b7]" aria-hidden="true" />
              Check before you trust
            </p>

            <h1
              id="hero-title"
              className="text-balance text-4xl font-semibold leading-[1.08] tracking-[-0.045em] text-white sm:text-6xl"
            >
              Make safer decisions before you share.
            </h1>

            <p className="mt-6 max-w-2xl text-pretty text-base leading-7 text-[#b0b0b0] sm:text-lg sm:leading-8">
              Inspect suspicious links and review the password security signals a website makes visible. Get a clearer
              picture before you trust a link or enter sensitive information.
            </p>

            <div className="mt-8 flex flex-wrap items-center gap-4">
              <a
                href="#security-checks"
                className="inline-flex min-h-12 items-center justify-center rounded-full bg-[#62d8b7] px-6 text-sm font-semibold text-[#10231e] transition-colors hover:bg-[#7ce5c8] active:bg-[#4fc6a4]"
              >
                Choose a security check
                <svg className="ml-2 size-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
                  <path d="M5 12h14m-6-6 6 6-6 6" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              </a>
              <p className="text-sm text-[#929292]">Two focused tools. No registration.</p>
            </div>
          </div>

          {/* Keep the two approved scanner panels as the main product interaction. */}
          <section id="security-checks" aria-label="Choose a security check" className="mt-14 scroll-mt-8">
            <div className="mb-5 flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
              <div>
                <p className="text-xs font-semibold uppercase tracking-[0.14em] text-[#62d8b7]">Start here</p>
                <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white">What would you like to check?</h2>
              </div>
              <p className="max-w-sm text-sm leading-6 text-[#929292]">
                Choose the check that matches what you want to inspect.
              </p>
            </div>

            <div className="grid gap-5 lg:grid-cols-2">
              <LinkScannerPanel />
              <PasswordCheckerPanel />
            </div>
          </section>

          <p className="mt-7 flex items-start gap-3 text-sm leading-6 text-[#929292]">
            <svg viewBox="0 0 24 24" className="mt-0.5 size-4 shrink-0 text-[#62d8b7]" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
              <rect x="5" y="10" width="14" height="11" rx="2" />
              <path d="M8 10V7a4 4 0 1 1 8 0v3" strokeLinecap="round" />
            </svg>
            Only submit website addresses you are authorized to inspect.
          </p>
        </section>

        <footer className="mx-auto flex max-w-5xl flex-col gap-2 border-t border-[#343434] pt-5 text-xs text-[#858585] sm:flex-row sm:items-center sm:justify-between">
          <span>LinkShield · Focused tools for safer links and password security</span>
          <span>Security checks provide guidance, not a guarantee of safety.</span>
        </footer>
      </div>
    </main>
  );
}
