import { SiteNavigation } from "@/components/SiteNavigation";
import { LinkScannerPanel } from "@/features/link-scanner/components/LinkScannerPanel";
import { PasswordCheckerPanel } from "@/features/password-checker/components/PasswordCheckerPanel";

// The homepage introduces the product before presenting its two security checks.
export default function HomePage() {
  return (
    <>
      <a
        href="#main-content"
        className="sr-only fixed left-4 top-4 z-[60] rounded-lg bg-[#62d8b7] px-4 py-3 font-semibold text-[#10231e] focus:not-sr-only"
      >
        Skip to content
      </a>

      <SiteNavigation />

      <main id="main-content" className="min-h-screen px-5 pb-10 pt-28 sm:px-8 sm:pt-36">
        <div className="mx-auto max-w-6xl">
          {/* Keep the hero focused on one promise and one primary action. */}
          <section aria-labelledby="hero-title" className="mx-auto max-w-5xl pb-14 pt-10 sm:pb-16 sm:pt-16">
            <div className="max-w-[680px]">
              <p className="mb-5 inline-flex min-h-8 items-center gap-2 rounded-full border border-[#31574e] bg-[#123d35]/50 px-3 py-1.5 text-xs font-semibold tracking-wide text-[#8de5cc]">
                <span className="size-1.5 rounded-full bg-[#62d8b7]" aria-hidden="true" />
                Check before you trust
              </p>

              <h1
                id="hero-title"
                className="text-balance bg-gradient-to-r from-white to-[#9b9b9b] bg-clip-text text-4xl font-semibold leading-10 tracking-tight text-transparent sm:text-6xl sm:leading-[1]"
              >
                Make safer decisions
                <br className="hidden sm:block" /> before you share.
              </h1>

              <p className="mt-6 max-w-[680px] text-pretty text-base leading-6 text-[#b0b0b0] sm:text-lg sm:leading-7">
                Inspect suspicious links and review the password security signals a website makes visible. Get a clearer
                picture before you trust a link or enter sensitive information.
              </p>

              <div className="mt-8 flex flex-wrap items-center gap-4">
                <a
                  href="#security-checks"
                  className="inline-flex min-h-12 items-center justify-center rounded-full bg-[#62d8b7] px-6 py-2 text-sm font-semibold text-[#10231e] transition-colors duration-300 hover:bg-[#7ce5c8] active:scale-[0.98] focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#62d8b7]"
                >
                  Choose a security check
                  <svg className="ml-2 size-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
                    <path d="M5 12h14m-6-6 6 6-6 6" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </a>
                <p className="text-sm text-[#a3a3a3]">Two focused tools. No registration.</p>
              </div>
            </div>

            {/* Present both approved tools as the product visual and next action. */}
            <section id="security-checks" aria-labelledby="security-checks-title" className="mt-14 scroll-mt-28 sm:mt-16">
              <div className="mb-5 flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
                <div>
                  <p className="text-xs font-semibold uppercase tracking-[0.14em] text-[#62d8b7]">Start here</p>
                  <h2 id="security-checks-title" className="mt-2 text-2xl font-semibold tracking-tight text-white">
                    What would you like to check?
                  </h2>
                </div>
                <p className="max-w-sm text-sm leading-6 text-[#a3a3a3]">
                  Choose the check that matches what you want to inspect.
                </p>
              </div>

              <div className="grid gap-5 lg:grid-cols-2">
                <LinkScannerPanel />
                <PasswordCheckerPanel />
              </div>
            </section>

            <p className="mt-7 flex items-start gap-3 text-sm leading-6 text-[#a3a3a3]">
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
    </>
  );
}
