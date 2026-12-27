import type { ReactNode } from "react";
import { Mark } from "@/components/shell/mark";
import { InfoIcon, TriangleAlertIcon } from "@/components/ui/icons";

/** The frame of the pages somebody sees before they have a session: one panel, which on a phone is the page. */
export function SignedOut({ title, lead, note, help, children }: { title: string; lead?: ReactNode; /** What brought the reader here. */ note?: ReactNode; /** One line under the form. */ help?: ReactNode; children: ReactNode }) {
  return (
    <div className="min-h-dvh sm:bg-frame sm:px-4 sm:pt-[clamp(2rem,15vh,9rem)] sm:pb-10">
      <main id="main" className="mx-auto flex max-w-100 flex-col bg-background max-sm:min-h-dvh sm:overflow-hidden sm:rounded-lg sm:border">
        <p className="flex h-12 shrink-0 items-center gap-2.5 border-b px-(--gutter) font-semibold">
          <Mark />
          Sentinel
        </p>
        {note}
        <div className="px-(--gutter) pt-5 pb-6">
          <h1 className="text-xl wrap-anywhere">{title}</h1>
          {lead ? <div className="mt-1 text-muted-foreground">{lead}</div> : null}
          <div className="mt-5">{children}</div>
        </div>
        {help ? <div className="flex min-h-11 flex-wrap items-center justify-between gap-x-4 border-t bg-well px-(--gutter) py-1 text-xs text-muted-foreground max-sm:mt-auto">{help}</div> : null}
      </main>
    </div>
  );
}

/** What brought the reader to a signed-out page: a line between its head and its form. */
export function Note({ warn, children }: { warn?: boolean; children: ReactNode }) {
  const Icon = warn ? TriangleAlertIcon : InfoIcon;
  return (
    <div role="status" className={`flex items-start gap-2.5 border-b px-(--gutter) py-3 text-muted-foreground ${warn ? "bg-warn-tint" : "bg-well"}`}>
      <Icon className={`mt-0.5 size-4 shrink-0 ${warn ? "text-warn" : "text-faint"}`} />
      <p className="min-w-0">{children}</p>
    </div>
  );
}
