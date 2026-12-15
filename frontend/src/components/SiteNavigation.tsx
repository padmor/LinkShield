// A single dark header keeps the project identity clear without extra navigation.
export function SiteNavigation() {
  return (
    <header className="w-full bg-slate-800 px-5 sm:px-8">
      <div className="mx-auto flex h-[4.5rem] max-w-6xl items-center">
        <a
          href="/"
          aria-label="LinkShield home"
          className="rounded-md text-xl font-semibold tracking-tight text-white focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-white"
        >
          LinkShield
        </a>
      </div>
    </header>
  );
}
