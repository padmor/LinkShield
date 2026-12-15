// This panel collects a website URL for public-facing password security inspection.
export function PasswordCheckerPanel() {
  return (
    <section
      aria-labelledby="password-checker-title"
      className="rounded-3xl border border-[#343434] bg-[#1f1f1f] p-6 shadow-[0_24px_80px_rgba(0,0,0,0.22)] sm:p-8"
    >
      <div className="flex items-center gap-3">
        <span className="flex size-11 items-center justify-center rounded-2xl bg-[#2b2a20] text-[#e8cf82]" aria-hidden="true">
          <svg viewBox="0 0 24 24" className="size-5" fill="none" stroke="currentColor" strokeWidth="1.8">
            <path d="M12 2.8 19 5v5.4c0 4.8-2.9 8.6-7 10.8-4.1-2.2-7-6-7-10.8V5l7-2.2Z" strokeLinejoin="round" />
            <path d="M8.5 12h7M12 8.5v7" strokeLinecap="round" />
          </svg>
        </span>
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.16em] text-[#e8cf82]">02 / Password security</p>
          <h2 id="password-checker-title" className="mt-1 text-xl font-semibold text-white">Inspect a website</h2>
        </div>
      </div>

      <p className="mt-5 max-w-md text-sm leading-6 text-[#aaa]">
        Enter a website address to inspect publicly observable password security signals.
      </p>

      <form className="mt-7">
        <label htmlFor="password-checker-url" className="mb-2 block text-sm font-medium text-[#e8e8e8]">
          Website URL
        </label>
        <input
          id="password-checker-url"
          name="url"
          type="url"
          inputMode="url"
          autoComplete="url"
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          placeholder="https://example.com"
          className="min-h-14 w-full rounded-2xl border border-[#454545] bg-[#181818] px-4 py-4 text-base text-white outline-none transition-colors placeholder:text-[#777] focus:border-[#e8cf82] focus:ring-2 focus:ring-[#e8cf82]/20"
        />
        <p className="mt-3 text-xs leading-5 text-[#858585]">
          A public website check cannot confirm how passwords are stored on the website's servers.
        </p>
      </form>
    </section>
  );
}
