import { Link } from "@/ui/link";
import type { ReactNode } from "react";
import { buttonLook } from "./button";

/** A page that has only one thing to say. */
export function Notice({ title, action, children }: { title: string; action?: ReactNode; children: ReactNode }) {
  return (
    <main id="main" className="mx-auto max-w-xl px-4 py-16">
      <h1 className="text-title">{title}</h1>
      <div className="mt-3 space-y-3 text-quiet">{children}</div>
      <div className="mt-6 flex flex-wrap gap-3">
        {action}
        <Link href="/" className={buttonLook()}>
          Go to runs
        </Link>
      </div>
    </main>
  );
}
