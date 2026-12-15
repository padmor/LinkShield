"use client";

import { useState } from "react";

// A compact floating navigation with an accessible full-screen mobile menu.
export function SiteNavigation() {
  const [isMenuOpen, setIsMenuOpen] = useState(false);

  // Close the mobile menu as soon as a visitor chooses its destination.
  function closeMenu() {
    setIsMenuOpen(false);
  }

  return (
    <header className="fixed inset-x-0 top-4 z-50 flex justify-center px-4">
      <div className="flex w-full max-w-5xl items-center justify-between rounded-2xl border border-white/10 bg-[#1f1f1f]/85 px-4 py-3 shadow-lg shadow-black/20 backdrop-blur-xl sm:px-5">
        <a
          href="/"
          aria-label="LinkShield home"
          className="relative z-10 flex min-h-11 items-center gap-3 rounded-lg"
          onClick={closeMenu}
        >
          <span className="flex size-9 items-center justify-center rounded-xl bg-[#123d35] text-[#62d8b7]" aria-hidden="true">
            <svg viewBox="0 0 24 24" className="size-5" fill="none" stroke="currentColor" strokeWidth="1.8">
              <path d="M12 2.8 19 5v5.4c0 4.8-2.9 8.6-7 10.8-4.1-2.2-7-6-7-10.8V5l7-2.2Z" strokeLinejoin="round" />
              <path d="m9 12 2 2 4-4" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </span>
          <span className="text-base font-semibold tracking-tight text-white">LinkShield</span>
        </a>

        <nav aria-label="Main navigation" className="hidden items-center gap-2 sm:flex">
          <a href="#security-checks" className="inline-flex min-h-11 items-center rounded-full px-4 text-sm font-medium text-[#d0d0d0] transition-colors duration-300 hover:bg-[#313131] hover:text-white">
            Security checks
          </a>
          <span className="rounded-full bg-[#272727] px-3 py-2 text-xs font-medium text-[#c2c2c2]">
            No account required
          </span>
        </nav>

        <button
          type="button"
          className="relative z-10 flex size-11 items-center justify-center rounded-xl text-white transition-colors duration-300 hover:bg-[#313131] focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#62d8b7] sm:hidden"
          aria-label={isMenuOpen ? "Close navigation menu" : "Open navigation menu"}
          aria-expanded={isMenuOpen}
          aria-controls="mobile-navigation"
          onClick={() => setIsMenuOpen((open) => !open)}
        >
          <span className="flex w-5 flex-col gap-1.5" aria-hidden="true">
            <span className={`h-0.5 w-5 rounded-full bg-current transition-transform duration-500 ease-[cubic-bezier(0.22,1,0.36,1)] ${isMenuOpen ? "translate-y-2 rotate-45" : ""}`} />
            <span className={`h-0.5 w-5 rounded-full bg-current transition-opacity duration-300 ${isMenuOpen ? "opacity-0" : "opacity-100"}`} />
            <span className={`h-0.5 w-5 rounded-full bg-current transition-transform duration-500 ease-[cubic-bezier(0.22,1,0.36,1)] ${isMenuOpen ? "-translate-y-2 -rotate-45" : ""}`} />
          </span>
        </button>
      </div>

      {isMenuOpen && (
        <nav
          id="mobile-navigation"
          aria-label="Mobile navigation"
          className="fixed inset-0 flex min-h-screen flex-col justify-center gap-6 bg-[#181818]/95 px-8 pt-20 backdrop-blur-2xl sm:hidden"
        >
          <a
            href="#security-checks"
            onClick={closeMenu}
            className="translate-y-0 text-3xl font-semibold text-white opacity-100 transition-all duration-500 ease-[cubic-bezier(0.22,1,0.36,1)]"
          >
            Security checks
          </a>
          <p className="text-sm text-[#a3a3a3]">Two focused tools. No account required.</p>
        </nav>
      )}
    </header>
  );
}
