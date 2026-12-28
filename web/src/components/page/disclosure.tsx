import type { ReactNode } from "react";
import { ChevronRightIcon } from "@/components/ui/icons";

/** Steps that only some readers need, in a form or a panel. Opens without script. */
export const Disclosure = ({ title, children }: { title: string; children: ReactNode }) => (
  <details className="group rounded-md border">
    <summary className="flex min-h-10 cursor-pointer list-none items-center gap-2 rounded-md px-3 font-medium transition-colors hover:bg-muted [&::-webkit-details-marker]:hidden">
      <ChevronRightIcon className="size-4 shrink-0 text-faint transition-transform group-open:rotate-90" />
      {title}
    </summary>
    <div className="flex flex-col gap-3 border-t px-3 py-3 text-xs text-muted-foreground">{children}</div>
  </details>
);

/** What is typed on a machine or into a file, to be selected with one press. */
export const Command = ({ children }: { children: string }) => (
  <pre className="rounded-md border bg-well px-3 py-2.5 font-mono text-xs leading-5 wrap-anywhere whitespace-pre-wrap text-foreground select-all">{children}</pre>
);
