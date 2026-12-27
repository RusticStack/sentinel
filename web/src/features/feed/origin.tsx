import type { RunSummary } from "@/api/types";
import { cn } from "@/lib/utils";
import { refOf } from "./describe";

/** Repository and branch or number. On a narrow window the author follows; in a column a branch that has no room for a few letters is left out. */
export function Origin({ run, single, author, className }: { run: RunSummary; single?: boolean; author?: boolean; className?: string }) {
  const { repository, pr } = run;
  const ref = refOf(run);
  return (
    <span className={cn("flex h-4.5 min-w-0 items-baseline gap-x-1.5 overflow-hidden text-xs text-muted-foreground", pr === null && !single ? "lg:flex-wrap" : "", className)} title={`${repository.tenant}/${repository.name}${ref ? ` ${ref}` : ""}`}>
      {single ? null : <span className={cn("truncate", pr === null ? "max-w-full shrink-0" : "min-w-0")}>{repository.name}</span>}
      {ref ? <span className={cn("text-faint", pr !== null ? "shrink-0" : single ? "min-w-0 truncate" : "min-w-0 truncate lg:min-w-7 lg:flex-1")}>{ref}</span> : null}
      {author && run.author ? <span className="max-w-[45%] shrink-0 truncate text-faint lg:hidden">{run.author}</span> : null}
    </span>
  );
}
