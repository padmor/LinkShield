// This panel accepts only the source and configuration formats supported by the API.
export function PasswordAuditPanel() {
  return (
    <section
      aria-labelledby="password-audit-title"
      className="rounded-3xl border border-[#343434] bg-[#1f1f1f] p-6 shadow-[0_24px_80px_rgba(0,0,0,0.22)] sm:p-8"
    >
      <div className="flex items-center gap-3">
        <span className="flex size-11 items-center justify-center rounded-2xl bg-[#2b2a20] text-[#e8cf82]" aria-hidden="true">
          <svg viewBox="0 0 24 24" className="size-5" fill="none" stroke="currentColor" strokeWidth="1.8">
            <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" strokeLinejoin="round" />
            <path d="M14 2v6h6M8 13h8M8 17h6" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </span>
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.16em] text-[#e8cf82]">02 / Password audit</p>
          <h2 id="password-audit-title" className="mt-1 text-xl font-semibold text-white">Review source files</h2>
        </div>
      </div>

      <p className="mt-5 max-w-md text-sm leading-6 text-[#aaa]">
        Choose source code or configuration files you are authorized to audit for unsafe password handling.
      </p>

      <form className="mt-7">
        <label
          htmlFor="audit-files"
          className="flex min-h-40 cursor-pointer flex-col items-center justify-center rounded-2xl border border-dashed border-[#555] bg-[#181818] px-5 py-7 text-center transition-colors hover:border-[#e8cf82] focus-within:border-[#e8cf82]"
        >
          <span className="flex size-10 items-center justify-center rounded-xl bg-[#2b2a20] text-[#e8cf82]" aria-hidden="true">
            <svg viewBox="0 0 24 24" className="size-5" fill="none" stroke="currentColor" strokeWidth="1.8">
              <path d="M12 16V4m0 0L7 9m5-5 5 5M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </span>
          <span className="mt-4 text-sm font-semibold text-white">Choose files to audit</span>
          <span className="mt-1 text-xs text-[#858585]">or drop them here</span>
          <input
            id="audit-files"
            name="files"
            type="file"
            multiple
            accept=".py,.js,.ts,.jsx,.tsx,.php,.java,.cs,.go,.rb,.sql,.yaml,.yml,.toml,.ini"
            className="sr-only"
          />
        </label>
        <p className="mt-3 text-xs leading-5 text-[#858585]">
          Up to 10 files · 1 MB per file · 10 MB total. Source and config files only.
        </p>
      </form>
    </section>
  );
}
