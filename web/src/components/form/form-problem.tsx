import type { ReactNode } from "react";
import { OctagonXIcon } from "@/components/ui/icons";

/** The place for a problem of the whole form. It is always there, because only a change inside it is announced. */
export function FormProblem({ children }: { children: ReactNode }) {
  return (
    <div role="alert" className="empty:hidden">
      {children ? (
        <div className="flex items-start gap-2.5 text-fail">
          <OctagonXIcon className="mt-0.5 size-4 shrink-0" />
          <div className="min-w-0">{children}</div>
        </div>
      ) : null}
    </div>
  );
}
