import type { ComponentProps, ReactNode } from "react";
import { Mark } from "@/components/shell/mark";
import { InfoIcon, TriangleAlertIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";

interface SignedOutProps {
  /** Left out where the page moves on by itself: its `Phase` brings the heading. */
  title?: string;
  lead?: ReactNode;
  /** What brought the reader here. */
  note?: ReactNode;
  /** One line under the form. */
  help?: ReactNode;
  /** For the setup: 560 px, and what is in it brings its own edges. */
  wide?: boolean;
  children: ReactNode;
}

/** The frame of the pages somebody sees before they have a session: one panel, which on a phone is the page. */
export function SignedOut({ title, lead, note, help, wide, children }: SignedOutProps) {
  return (
    <div className={`min-h-dvh sm:bg-frame sm:px-4 sm:pb-10 ${wide ? "sm:pt-[clamp(1rem,8vh,6rem)]" : "sm:pt-[clamp(2rem,15vh,9rem)]"}`}>
      <main id="main" className={`mx-auto flex flex-col bg-background max-sm:min-h-dvh sm:overflow-hidden sm:rounded-lg sm:border ${wide ? "max-w-140" : "max-w-100"}`}>
        <p className="flex h-12 shrink-0 items-center gap-2.5 border-b px-(--gutter) font-semibold">
          <Mark />
          Sentinel
        </p>
        {note}
        <div className={wide ? "" : "px-(--gutter) pt-5 pb-6"}>
          {title ? (
            <>
              <h1 className="text-xl wrap-anywhere">{title}</h1>
              {lead ? <div className="mt-1 text-muted-foreground">{lead}</div> : null}
              <div className="mt-5">{children}</div>
            </>
          ) : (
            children
          )}
        </div>
        {help ? <div className="flex min-h-11 flex-wrap items-center justify-between gap-x-4 border-t bg-well px-(--gutter) py-1 text-xs text-muted-foreground max-sm:mt-auto">{help}</div> : null}
      </main>
    </div>
  );
}

/** A way to another signed-out page, in the line under the form. */
export const HelpLink = ({ href, children }: Pick<ComponentProps<typeof Link>, "href" | "children">) => (
  <Link href={href} className="flex min-h-8 items-center transition-colors hover:text-foreground hover:underline">
    {children}
  </Link>
);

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
