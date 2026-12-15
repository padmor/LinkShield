// This panel collects a public website address for password security inspection.
export function PasswordCheckerPanel() {
  return (
    <section
      aria-labelledby="password-checker-title"
      className="rounded-2xl border border-neutral-200 bg-white p-6 sm:p-8"
    >
      <h2 id="password-checker-title" className="text-2xl font-semibold tracking-tight text-neutral-950">
        Inspect a website
      </h2>

      <form className="mt-8">
        <label htmlFor="password-checker-url" className="mb-2 block text-sm font-medium text-neutral-800">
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
          className="min-h-14 w-full rounded-lg border border-neutral-300 bg-white px-4 py-3 text-base text-neutral-950 outline-none transition-colors duration-300 placeholder:text-neutral-500 focus:border-emerald-700 focus:ring-2 focus:ring-emerald-700/20"
        />
      </form>
    </section>
  );
}
