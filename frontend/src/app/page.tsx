import { ArrowUpRight, FileSearch, Link2, LockKeyhole, ShieldCheck } from "lucide-react";

// The first page introduces only the two approved LinkShield security tools.
export default function HomePage() {
  return (
    <main className="min-h-screen px-5 py-6 sm:px-8 lg:px-12">
      <div className="mx-auto flex min-h-[calc(100vh-3rem)] max-w-6xl flex-col">
        <header className="flex items-center justify-between border-b border-[var(--border)] pb-5">
          <a href="/" aria-label="LinkShield home" className="flex items-center gap-2.5">
            <span className="flex size-9 items-center justify-center rounded-xl bg-[var(--accent)] text-white"><ShieldCheck size={20} strokeWidth={2.2} /></span>
            <span className="text-lg font-semibold tracking-tight">LinkShield</span>
          </a>
          <span className="rounded-full border border-[var(--border)] bg-white px-3 py-1.5 text-xs font-medium text-[var(--muted)]">Security scanner</span>
        </header>

        <section className="flex flex-1 flex-col justify-center py-16 sm:py-24">
          <div className="max-w-2xl">
            <div className="mb-6 inline-flex items-center gap-2 rounded-full bg-[var(--accent-soft)] px-3 py-1.5 text-sm font-medium text-[var(--accent)]">
              <span className="size-1.5 rounded-full bg-[var(--accent)]" />Check before you trust
            </div>
            <h1 className="max-w-xl text-4xl font-semibold leading-tight tracking-[-0.04em] sm:text-6xl">Make safer decisions before you share.</h1>
            <p className="mt-5 max-w-xl text-base leading-7 text-[var(--muted)] sm:text-lg">Check a link for suspicious behavior or review authorized source files for unsafe password handling.</p>
          </div>

          <div className="mt-12 grid gap-4 md:grid-cols-2">
            <article className="group rounded-2xl border border-[var(--border)] bg-[var(--surface)] p-6 shadow-sm transition duration-300 hover:-translate-y-1 hover:shadow-md">
              <div className="flex size-11 items-center justify-center rounded-xl bg-[var(--accent-soft)] text-[var(--accent)]"><Link2 size={22} /></div>
              <h2 className="mt-5 text-xl font-semibold">Link security checker</h2>
              <p className="mt-2 max-w-sm text-sm leading-6 text-[var(--muted)]">Inspect a URL for phishing signals, unsafe redirects, and connection security.</p>
              <div className="mt-6 inline-flex items-center gap-2 text-sm font-semibold text-[var(--accent)]">Link scanner interface coming next <ArrowUpRight size={16} /></div>
            </article>
            <article className="rounded-2xl border border-[var(--border)] bg-[var(--surface)] p-6 shadow-sm">
              <div className="flex size-11 items-center justify-center rounded-xl bg-[#f0f2fb] text-[#555d9b]"><FileSearch size={22} /></div>
              <h2 className="mt-5 text-xl font-semibold">Plain text password detector</h2>
              <p className="mt-2 max-w-sm text-sm leading-6 text-[var(--muted)]">Review source code and audit files for plaintext passwords and insecure handling.</p>
              <div className="mt-6 inline-flex items-center gap-2 text-sm font-semibold text-[#555d9b]">Password audit interface coming next <ArrowUpRight size={16} /></div>
            </article>
          </div>

          <div className="mt-8 flex items-start gap-3 rounded-xl border border-[var(--border)] bg-white/70 p-4 text-sm text-[var(--muted)]">
            <LockKeyhole className="mt-0.5 shrink-0 text-[var(--accent)]" size={17} />
            <p>Only submit links you are authorized to inspect and source files you are permitted to audit.</p>
          </div>
        </section>
        <footer className="border-t border-[var(--border)] py-5 text-xs text-[var(--muted)]">LinkShield · Focused tools for safer links and password handling</footer>
      </div>
    </main>
  );
}