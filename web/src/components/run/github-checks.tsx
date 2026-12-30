import type { GithubCheck } from "@/api/types";
import { StateGlyph } from "@/components/state";
import { ExternalLinkIcon } from "@/components/ui/icons";
import { clock } from "@/lib/format";
import { endOf } from "./github-end";

/** One check a row, each a link to what it is about. Without a clock of its own, so that a page of the server needs no script for it. */
export function GithubChecks({ checks, now }: { checks: GithubCheck[]; now: number }) {
  return (
    <ul className="border-t">
      {checks.map((check, at) => {
        const [glyph, end] = endOf(check, now);
        const took = check.started_ms === null || check.completed_ms === null ? null : check.completed_ms - check.started_ms;
        const row = (
          <>
            <StateGlyph state={glyph} size={12} />
            <span className="min-w-0 flex-1 truncate" title={check.name}>
              {check.name}
            </span>
            <span className="max-w-[30%] shrink-0 truncate text-muted-foreground max-md:hidden" title={check.app}>
              {check.app}
            </span>
            <span className="w-28 shrink-0 truncate text-right text-muted-foreground md:text-left">{end}</span>
            <span className="w-12 shrink-0 text-right text-muted-foreground tabular-nums">{took === null || took < 0 ? null : clock(took)}</span>
            {check.url ? <ExternalLinkIcon className="size-3 text-faint" /> : <span className="w-3 shrink-0" />}
          </>
        );
        const look = "flex min-h-8 items-center gap-2.5 px-(--gutter) text-xs pointer-coarse:min-h-11";
        return (
          <li key={at}>
            {check.url ? (
              <a href={check.url} target="_blank" rel="noreferrer" className={`${look} -outline-offset-2! transition-colors hover:bg-muted`}>
                {row}
              </a>
            ) : (
              <div className={look}>{row}</div>
            )}
          </li>
        );
      })}
    </ul>
  );
}
