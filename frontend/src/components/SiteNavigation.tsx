// Keep the one page header quiet so the product name is the only brand copy.
export function SiteNavigation() {
  return (
    <header className="w-full px-5 pt-6 sm:px-8">
      <div className="mx-auto flex max-w-6xl items-center">
        <a
          href="/"
          aria-label="LinkShield home"
          className="rounded-md text-xl font-semibold tracking-tight text-neutral-950 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-emerald-700"
        >
          LinkShield
        </a>
      </div>
    </header>
  );
}
