import type { Route } from "next";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { OPENS, RowLink } from "./opens";

/** One grid for the rows of a list and their skeleton: a mark, two lines, and at the right what is compared down the list. */
export const LIST_ROW = "grid grid-cols-[16px_minmax(0,1fr)_auto] gap-x-3 px-(--gutter) py-2.5";

/**
 * A row of two lines that opens a page wherever it is pressed, the same on every width. `end` has two lines of its own.
 * `children` lie under the second line, and what can be pressed in them does what it says.
 */
export function ListRow({ mark, title, tip, href, line, end, fresh, children, ...props }: { mark: ReactNode; title: ReactNode; /** What does not fit, once the pointer rests on the row. */ tip?: string; href: Route; line: ReactNode; end?: ReactNode; /** Came while the list was open. */ fresh?: boolean; children?: ReactNode; "data-run"?: string }) {
  return (
    <li className={cn(OPENS, "border-b hover:bg-muted", fresh && "arrive")} {...props}>
      <div className={LIST_ROW}>
        <span className="flex h-5 items-center justify-center">{mark}</span>
        <div className="min-w-0">
          <RowLink href={href} title={tip} className="block truncate leading-5 font-medium outline-none">
            {title}
          </RowLink>
          <div className="mt-0.5 truncate text-xs text-muted-foreground">{line}</div>
          {children}
        </div>
        {end ? <div className="text-right text-xs leading-5 whitespace-nowrap text-muted-foreground *:block *:not-first:mt-0.5 *:not-first:leading-4">{end}</div> : null}
      </div>
    </li>
  );
}
