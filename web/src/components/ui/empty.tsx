import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

/** Says what will be here, and offers the one thing to do about it. No picture. */
export function Empty({ title, action, className, children }: { title: ReactNode; action?: ReactNode; className?: string; children?: ReactNode }) {
  return (
    <div data-slot="empty" className={cn("flex flex-col items-start gap-3 px-(--gutter) py-10", className)}>
      <div className="flex max-w-[72ch] flex-col gap-1">
        <p className="text-base">{title}</p>
        {children ? <div className="text-sm text-muted-foreground">{children}</div> : null}
      </div>
      {action}
    </div>
  );
}
