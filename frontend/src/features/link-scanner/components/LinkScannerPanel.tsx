// This panel collects a link for the link security checker.
export function LinkScannerPanel() {
  return (
    <section
      aria-labelledby="link-scanner-title"
      className="rounded-2xl border border-neutral-200 bg-white p-6 sm:p-8"
    >
      <h1 id="link-scanner-title" className="text-2xl font-semibold tracking-tight text-neutral-950">
        Check a link
      </h1>

      <form className="mt-8">
        <label htmlFor="link-url" className="mb-2 block text-sm font-medium text-neutral-800">
          Website URL
        </label>
        <textarea
          id="link-url"
          name="url"
          rows={4}
          placeholder="Paste link"
          spellCheck={false}
          autoCapitalize="none"
          autoCorrect="off"
          className="min-h-32 w-full resize-y rounded-lg border border-neutral-300 bg-white px-4 py-3 text-base text-neutral-950 outline-none transition-colors duration-300 placeholder:text-neutral-500 focus:border-emerald-700 focus:ring-2 focus:ring-emerald-700/20"
        />
      </form>
    </section>
  );
}
