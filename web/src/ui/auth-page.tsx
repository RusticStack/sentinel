import type { ReactNode } from "react";

/** The frame of the pages somebody sees before they have a session. */
export function AuthPage({ wide = false, children }: { wide?: boolean; children: ReactNode }) {
  return (
    <main id="main" className={`mx-auto ${wide ? "max-w-2xl" : "max-w-sm"} px-4 py-[clamp(2rem,12vh,8rem)]`}>
      <p className="flex items-center gap-2 font-bold">
        <svg viewBox="0 0 32 32" className="size-6" fill="currentColor" fillRule="evenodd" aria-hidden="true">
          <path d="M16 2a14 14 0 1 0 0 28 14 14 0 0 0 0-28Zm0 4a10 10 0 1 1 0 20 10 10 0 0 1 0-20Zm0 4a6 6 0 0 1 0 12Z" />
        </svg>
        Sentinel
      </p>
      {children}
    </main>
  );
}
