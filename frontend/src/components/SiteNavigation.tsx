// Keep the project identity simple and consistent with the approved design.
export function SiteNavigation() {
  return (
    <header className="w-full bg-slate-800 px-5 sm:px-8">
      <div className="mx-auto flex h-[4.5rem] max-w-6xl items-center">
        <a
          href="/"
          aria-label="LinkShield home"
          className="inline-flex items-center gap-3 rounded-md text-xl font-semibold tracking-tight text-white focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-white"
        >
          {/* Shield and lock mark selected for LinkShield. */}
          <svg
            aria-hidden="true"
            viewBox="0 0 40 40"
            className="h-12 w-12 shrink-0"
            fill="none"
          >
            <path
              d="M20 3.5 34 9v10.2c0 8.2-5.7 14.1-14 17.3C11.7 33.3 6 27.4 6 19.2V9l14-5.5Z"
              fill="#2563EB"
              stroke="#93C5FD"
              strokeWidth="1.5"
              strokeLinejoin="round"
            />
            <rect
              x="13.5"
              y="18"
              width="13"
              height="10"
              rx="2"
              fill="white"
            />
            <path
              d="M16.5 18v-3a3.5 3.5 0 0 1 7 0v3"
              stroke="white"
              strokeWidth="2.5"
              strokeLinecap="round"
            />
            <circle cx="20" cy="23" r="1.3" fill="#2563EB" />
          </svg>

          <span>LinkShield</span>
        </a>
      </div>
    </header>
  );
}
