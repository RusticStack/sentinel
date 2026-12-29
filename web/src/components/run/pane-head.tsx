"use client";
import type { Route } from "next";
import { createContext, type ReactNode, useContext } from "react";
import type { Job, Run } from "@/api/types";
import { buttonVariants } from "@/components/ui/button";
import { ChevronDownIcon } from "@/components/ui/icons";
import { MenuButton } from "@/components/ui/menu-button";
import { columnMenu, JobGlyph } from "./job-column";

/** Opens another part of the run without a new page. */
export const Choose = createContext<(href: Route) => void>(() => {});

/** What the right side of a run shows. Its name opens the menu of the others where there is no column beside it. */
export function PaneHead({ run, job, mark, action, children }: { run: Run; /** Null: the summary. */ job: Job | null; /** In place of the job's own. */ mark?: ReactNode; /** At the end of the row. */ action?: ReactNode; children?: ReactNode }) {
  const choose = useContext(Choose);
  const name = job?.name ?? "Summary";
  return (
    <div className="flex min-h-10 shrink-0 flex-wrap items-center gap-x-3 border-b px-(--gutter) py-1">
      <h2 className="flex min-w-0 items-center gap-2 font-medium">
        {mark ?? (job ? <JobGlyph job={job} /> : null)}
        <span className="min-w-0 truncate max-md:hidden" title={name}>
          {name}
        </span>
        <MenuButton items={() => columnMenu(run, choose)} align="start" menuLabel="Jobs of this run" menuClassName="max-w-80" className={buttonVariants({ variant: "ghost", size: "sm", className: "-mx-1.5 min-w-0 md:hidden" })}>
          <span className="truncate">{name}</span>
          <ChevronDownIcon className="size-3.5 shrink-0 text-faint" />
        </MenuButton>
      </h2>
      {children ? <div className="flex min-w-0 flex-wrap items-center gap-x-3 text-xs text-muted-foreground">{children}</div> : null}
      {action ? <div className="ml-auto">{action}</div> : null}
    </div>
  );
}
