// This panel gives visitors a direct place to paste a URL for inspection.
export function LinkScannerPanel() {
  return (
    <section
      aria-labelledby="link-scanner-title"
      className="rounded-3xl border border-[#343434] bg-[#1f1f1f] p-6 shadow-[0_24px_80px_rgba(0,0,0,0.22)] sm:p-8"
    >
      <div className="flex items-center gap-3">
        <span className="flex size-11 items-center justify-center rounded-2xl bg-[#123d35] text-[#62d8b7]" aria-hidden="true">
          <svg viewBox="0 0 24 24" className="size-5" fill="none" stroke="currentColor" strokeWidth="1.8">
            <path d="M10 13a5 5 0 0 0 7.07 0l2-2A5 5 0 0 0 12 3.93l-1.15 1.15" strokeLinecap="round" strokeLinejoin="round" />
            <path d="M14 11a5 5 0 0 0-7.07 0l-2 2A5 5 0 0 0 12 20.07l1.15-1.15" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </span>
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.16em] text-[#62d8b7]">01 / Link inspection</p>
          <h2 id="link-scanner-title" className="mt-1 text-xl font-semibold text-white">Check a link</h2>
        </div>
      </div>

      <p className="mt-5 max-w-md text-sm leading-6 text-[#aaa]">
        Paste the URL you want to inspect. LinkShield checks for phishing signals, unsafe redirects, and connection risks.
      </p>

      <form className="mt-7">
        <label htmlFor="link-url" className="mb-2 block text-sm font-medium text-[#e8e8e8]">
          Website URL
        </label>
        <textarea
          id="link-url"
          name="url"
          rows={3}
          placeholder="Paste your link here…"
          spellCheck={false}
          autoCapitalize="none"
          autoCorrect="off"
          className="min-h-28 w-full resize-y rounded-2xl border border-[#454545] bg-[#181818] px-4 py-4 text-base text-white outline-none transition-colors placeholder:text-[#777] focus:border-[#62d8b7] focus:ring-2 focus:ring-[#62d8b7]/20"
        />
        <p className="mt-3 text-xs leading-5 text-[#858585]">
          Enter a complete link beginning with https:// or http://.
        </p>
      </form>
    </section>
  );
}
