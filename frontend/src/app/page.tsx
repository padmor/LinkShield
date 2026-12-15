import { LinkScannerPanel } from "@/features/link-scanner/components/LinkScannerPanel";
import { PasswordAuditPanel } from "@/features/password-audit/components/PasswordAuditPanel";

// The homepage puts both approved security tools directly in the visitor's path.
export default function HomePage() {
  return (
    <main id="main-content" className="min-h-screen px-5 pb-8 pt-5 sm:px-8 sm:pt-7">
      <div className="mx-auto max-w-6xl">
        {/* Compact identity bar keeps attention on the two scanner inputs. */}
        <header className="mx-auto flex max-w-5xl items-center justify-between rounded-full border border-[#343434] bg-[#1f1f1f]/90 px-5 py-3 shadow-lg shadow-black/10 backdrop-blur-xl">
          <a href="/" aria-label="LinkShield home" className="flex items-center gap-3">
            <span className="flex size-9 items-center justify-center rounded-xl bg-[#123d35] text-[#62d8b7]" aria-hidden="true">
              <svg viewBox="0 0 24 24" className="size-5" fill="none" stroke="currentColor" strokeWidth="1.8">
                <path d="M12 2.8 19 5v5.4c0 4.8-2.9 8.6-7 10.8-4.1-2.2-7-6-7-10.8V5l7-2.2Z" strokeLinejoin="round" />
                <path d="m9 12 2 2 4-4" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </span>
            <span className="text-base font-semibold tracking-tight text-white">LinkShield</span>
          </a>
          <span className="rounded-full bg-[#292929] px-3 py-1.5 text-xs font-medium text-[#b8b8b8]">
            Public security scanner
          </span>
        </header>

        {/* Hero copy and scanner panels are the first visible task area. */}
        <section className="mx-auto max-w-5xl pb-16 pt-16 sm:pb-20 sm:pt-24">
          <div className="max-w-3xl">
            <p className="mb-5 inline-flex items-center gap-2 rounded-full border border-[#31574e] bg-[#123d35]/60 px-3 py-1.5 text-xs font-semibold uppercase tracking-[0.13em] text-[#8de5cc]">
              <span className="size-1.5 rounded-full bg-[#62d8b7]" aria-hidden="true" />
              Check before you trust
            </p>
            <h1 className="max-w-[680px] text-balance text-4xl font-semibold leading-[1.08] tracking-[-0.045em] text-white sm:text-6xl">
              Make safer decisions before you share.
            </h1>
            <p className="mt-6 max-w-2xl text-pretty text-base leading-7 text-[#aaa] sm:text-lg sm:leading-8">
              Inspect suspicious links and review source files for insecure password handling. Choose a tool below to get started.
            </p>
            <p className="mt-4 text-sm font-medium text-[#62d8b7]">
              Two focused security tools. No account required.
            </p>
          </div>

          {/* Separate panels make each scanning task immediately recognizable. */}
          <div className="mt-12 grid gap-5 lg:grid-cols-2">
            <LinkScannerPanel />
            <PasswordAuditPanel />
          </div>

          <p className="mt-7 flex items-start gap-3 text-sm leading-6 text-[#8c8c8c]">
            <svg viewBox="0 0 24 24" className="mt-0.5 size-4 shrink-0 text-[#62d8b7]" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
              <rect x="5" y="10" width="14" height="11" rx="2" />
              <path d="M8 10V7a4 4 0 1 1 8 0v3" strokeLinecap="round" />
            </svg>
            Only submit links you are authorized to inspect and source files you are permitted to audit.
          </p>
        </section>

        <footer className="mx-auto flex max-w-5xl flex-col gap-2 border-t border-[#343434] pt-5 text-xs text-[#777] sm:flex-row sm:items-center sm:justify-between">
          <span>LinkShield · Focused tools for safer links and password handling</span>
          <span>Security checks provide guidance, not a guarantee of safety.</span>
        </footer>
      </div>
    </main>
  );
}
