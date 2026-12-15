import { SiteNavigation } from "@/components/SiteNavigation";
import { ResultPreview } from "@/features/scanner-entry/components/ResultPreview";
import { ScannerBar } from "@/features/scanner-entry/components/ScannerBar";

// Keep the homepage focused on the scanner and its report preview.
export default function HomePage() {
  return (
    <>
      <a
        href="#main-content"
        className="sr-only fixed left-4 top-4 z-50 rounded-md bg-blue-700 px-4 py-3 font-semibold text-white focus:not-sr-only"
      >
        Skip to content
      </a>

      <SiteNavigation />

      <main id="main-content" className="min-h-[calc(100vh-4.5rem)] bg-white">
        <section
          aria-labelledby="page-title"
          className="mx-auto flex w-full max-w-6xl flex-col items-center px-5 pb-20 pt-20 sm:px-8 sm:pt-24"
        >
          <h1
            id="page-title"
            className="text-center text-5xl font-semibold tracking-tight text-slate-950 sm:text-6xl"
          >
            LinkShield
          </h1>

          <div className="mt-16 w-full">
            <ScannerBar />
          </div>

          <ResultPreview />
        </section>

        <div aria-hidden="true" className="min-h-48 w-full bg-slate-100" />
      </main>
    </>
  );
}
