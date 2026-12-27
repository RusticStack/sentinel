"use client";
import type { RunSummary } from "@/api/types";
import { LiveGlyph } from "@/components/state";
import { Elapsed } from "@/components/time/elapsed";
import { lanesOf } from "@/components/time/lanes";
import { RunShape } from "@/components/time/run-shape";
import { Link } from "@/components/ui/link";
import { refOf } from "@/features/feed/describe";
import { overUsual } from "@/features/runs/compare";
import { titleOf } from "@/features/runs/names";
import { useOverTime } from "@/lib/clock";
import { counter } from "@/lib/format";
import { runHref } from "@/lib/routes";
import { cn } from "@/lib/utils";
import { COLUMNS } from "./need-row";

export function RunningRow({ run, axis, first }: { run: RunSummary; axis: number; /** When the server read the page. */ first: number }) {
  const { queued_ms, usual_ms, author, repository, jobs = [] } = run;
  const ref = refOf(run);
  return (
    <li className="border-t hover:bg-muted has-[a:focus-visible]:bg-muted">
      <Link href={runHref(run.id)} className={cn("grid items-center py-2.5 focus-visible:outline-offset-[-2px] max-md:grid-cols-[14px_minmax(0,1fr)_auto]", COLUMNS)}>
        <LiveGlyph state="active" since={queued_ms} usual={usual_ms} label />
        <span className="min-w-0">
          <span className="block truncate font-medium">{titleOf(run)}</span>
          <span className="block truncate text-xs text-faint">
            {repository.name}
            {ref ? ` ${ref}` : ""}
            {author ? `, ${author}` : ""}
          </span>
        </span>
        <span className="max-md:hidden">{jobs.length ? <RunShape lanes={lanesOf(jobs)} axis={axis} usual={usual_ms} since={queued_ms} /> : null}</span>
        <Left since={queued_ms} usual={usual_ms} first={first} />
      </Link>
    </li>
  );
}

/** "1:03 left", then by how much it is over, and without a usual time how long it has been. */
function Left({ since, usual, first }: { since: number; usual: number | null; first: number }) {
  const left = useOverTime((now) => (usual === null ? 0 : Math.round((since + usual - now) / 1000)), usual !== null, first);
  if (usual === null) return <Elapsed since={since} className="text-right text-xs text-live" />;
  const late = overUsual(usual - left * 1000, usual) !== null;
  return (
    <span className={cn("text-right text-xs whitespace-nowrap", late ? "text-warn" : "text-live")} suppressHydrationWarning>
      {left >= 0 ? `${counter(left * 1000)} left` : `${counter(-left * 1000)} over`}
    </span>
  );
}
