import { SiteNavigation } from "@/components/SiteNavigation";
import { LinkScannerPanel } from "@/features/link-scanner/components/LinkScannerPanel";
import { PasswordCheckerPanel } from "@/features/password-checker/components/PasswordCheckerPanel";

// Keep the public product on one page with only the two requested tools.
export default function HomePage() {
  return (
    <>
      <a
        href="#main-content"
        className="sr-only fixed left-4 top-4 z-50 rounded-md bg-emerald-700 px-4 py-3 font-semibold text-white focus:not-sr-only"
      >
        Skip to content
      </a>

      <SiteNavigation />

      <main id="main-content" className="px-5 pb-16 pt-12 sm:px-8 sm:pt-16">
        <div className="mx-auto grid max-w-6xl gap-6 lg:grid-cols-2">
          <LinkScannerPanel />
          <PasswordCheckerPanel />
        </div>
      </main>
    </>
  );
}
