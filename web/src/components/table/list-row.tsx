import type { Route } from "next";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { OPENS, RowLink } from "./opens";

/** One grid for the rows of a list and their skeleton: a mark, two lines, and at the right what is compared down the list. */
export const LIST_ROW = "grid grid-cols-[16px_minmax(0,1fr)_auto] gap-x-3 px-(--gutter) py-2.5";
/** Where a list is a container and very wide, what `aside` says stands beside the title and not after the line. */
const BESIDE = "@min-[90rem]:grid-cols-[16px_minmax(0,3fr)_minmax(0,4fr)_7rem]";

/**
 * A row of two lines that opens a page wherever it is pressed, the same on every width. `end` has two lines of its own.
 * `children` lie under the second line, and what can be pressed in them does what it says.
 */
export function ListRow({ mark, title, tip, href, line, aside, end, fresh, children, ...props }: { mark: ReactNode; title: ReactNode; /** What does not fit, once the pointer rests on the row. */ tip?: string; href: Route; line: ReactNode; /** Why, or what about it. It follows the line, or stands beside it. */ aside?: ReactNode; end?: ReactNode; /** Came while the list was open. */ fresh?: boolean; children?: ReactNode; "data-run"?: string }) {
  return (
    <li className={cn(OPENS, "border-b hover:bg-muted", fresh && "arrive")} {...props}>
      <div className={cn(LIST_ROW, BESIDE)}>
        <span className="flex h-5 items-center justify-center">{mark}</span>
        <div className="min-w-0 @min-[90rem]:contents">
          <RowLink href={href} title={tip} className="block truncate leading-5 font-medium outline-none">
            {title}
          </RowLink>
          <div className="mt-0.5 truncate text-xs text-muted-foreground @min-[90rem]:contents">
            <span className="@min-[90rem]:col-start-2 @min-[90rem]:mt-0.5 @min-[90rem]:truncate">{line}</span>
            {aside ? (
              <span className="@min-[90rem]:col-start-3 @min-[90rem]:row-span-2 @min-[90rem]:row-start-1 @min-[90rem]:truncate @min-[90rem]:self-center">
                <span className="@min-[90rem]:hidden"> · </span>
                {aside}
              </span>
            ) : null}
          </div>
          {children}
        </div>
        {end ? <div className="text-right text-xs leading-5 whitespace-nowrap text-muted-foreground @min-[90rem]:col-start-4 @min-[90rem]:row-span-2 @min-[90rem]:row-start-1 *:block *:not-first:mt-0.5 *:not-first:leading-4">{end}</div> : null}
      </div>
    </li>
  );
}
