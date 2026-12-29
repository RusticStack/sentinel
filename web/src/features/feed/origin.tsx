import type { RunSummary } from "@/api/types";
import { cn } from "@/lib/utils";
import { refOf } from "./describe";

/**
 * Repository and branch or pull request, of which the repository is the last to be cut. In a column a number without room is
 * left out, and so is a branch without room for a few letters. On a narrow window the author follows.
 */
export function Origin({ run, single, numbered, author, className }: { run: RunSummary; single?: boolean; /** Its own number, where the branch or pull request is said above. */ numbered?: boolean; author?: boolean; className?: string }) {
  const { repository, pr } = run;
  // A number alone is a run's.
  const ref = numbered ? `#${run.number}` : pr === null ? refOf(run) : `PR #${pr}`;
  return (
    <span className={cn("flex h-4.5 min-w-0 items-baseline gap-x-1.5 overflow-hidden text-xs text-muted-foreground lg:flex-wrap", className)} title={`${repository.tenant}/${repository.name}${ref ? ` ${ref}` : ""}`}>
      {single ? null : <span className="max-w-full shrink-0 truncate">{repository.name}</span>}
      {ref ? <span className={cn("min-w-0 truncate text-faint", single ? "lg:max-w-full" : pr === null ? "lg:min-w-7 lg:flex-1" : "lg:shrink-0")}>{ref}</span> : null}
      {author && run.author ? <span className="min-w-0 truncate text-faint lg:hidden">{run.author}</span> : null}
    </span>
  );
}
