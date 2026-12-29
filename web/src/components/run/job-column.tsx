import { useState } from "react";
import type { Job, Run } from "@/api/types";
import { LiveGlyph, StateGlyph } from "@/components/state";
import { Elapsed } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";
import { ChartNoAxesColumnIcon, ChevronRightIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import type { MenuEntry } from "@/components/ui/menu-button";
import { columnOf, type Entry, type Item } from "@/features/runs/column";
import { clock } from "@/lib/format";
import { jobHref, summaryHref } from "@/lib/routes";
import { isLive, shownState } from "@/lib/states";
import { cn } from "@/lib/utils";

/** Cells of an open matrix that are listed before somebody asks for the rest. */
const CELLS = 24;
const ROW = "flex min-h-8 w-full items-center gap-2.5 pr-3 text-left text-xs -outline-offset-2! transition-colors hover:bg-muted aria-[current]:bg-accent aria-[current]:font-medium pointer-coarse:min-h-11";

/** The parts of a run: its summary, and its jobs with what failed first. */
export function JobColumn({ run, job, onNear }: { run: Run; /** The one that is open. Null: the summary is. */ job: Job | null; /** Somebody is about to open it. */ onNear: (job: Job) => void }) {
  const items = columnOf(run.jobs);
  const [turned, setTurned] = useState<Record<string, boolean>>({});
  const row = (entry: Entry, cell: boolean) => <Row key={entry.job.id} run={run.id} entry={entry} cell={cell} current={entry.job.id === job?.id} onNear={onNear} />;
  return (
    <nav aria-label="Jobs of this run" className="relative w-66 shrink-0 overflow-y-auto border-r py-2 max-md:hidden">
      <Link href={summaryHref(run.id)} aria-current={job ? undefined : "page"} className={cn(ROW, "mb-1 pl-(--gutter)")}>
        <ChartNoAxesColumnIcon className="size-3.5 shrink-0 text-muted-foreground" />
        Summary
      </Link>
      <ul>
        {items.map((item) =>
          item.kind === "job" ? (
            row(item.entry, false)
          ) : (
            <Matrix key={item.key} item={item} open={turned[item.key] ?? (item.failed > 0 || item.cells.some((cell) => cell.job.id === job?.id))} onTurn={(open) => setTurned({ ...turned, [item.key]: open })} row={(entry) => row(entry, true)} />
          ),
        )}
      </ul>
    </nav>
  );
}

function Matrix({ item, open, onTurn, row }: { item: Extract<Item, { kind: "matrix" }>; open: boolean; onTurn: (open: boolean) => void; row: (entry: Entry) => React.ReactNode }) {
  const [all, setAll] = useState(false);
  const { name, state, failed, cells } = item;
  const shown = all ? cells : cells.slice(0, Math.max(CELLS, failed));
  return (
    <li>
      <button type="button" aria-expanded={open} onClick={() => onTurn(!open)} className={cn(ROW, "pl-(--gutter)")}>
        <StateGlyph state={state} size={12} label />
        <span className="min-w-0 truncate" title={name}>
          {name}
        </span>
        <span className="shrink-0 text-muted-foreground">{failed ? `${failed} of ${cells.length} failed` : `${cells.length} jobs`}</span>
        <ChevronRightIcon className={cn("ml-auto size-3.5 shrink-0 text-faint", open ? "rotate-90" : "")} />
      </button>
      {open ? (
        <ul>
          {shown.map(row)}
          {cells.length > shown.length ? (
            <li>
              <Button variant="ghost" size="sm" className="ml-[calc(var(--gutter)+0.75rem)] text-xs" onClick={() => setAll(true)}>
                {cells.length - shown.length} more
              </Button>
            </li>
          ) : null}
        </ul>
      ) : null}
    </li>
  );
}

function Row({ run, entry: { job, label }, cell, current, onNear }: { run: string; entry: Entry; cell: boolean; current: boolean; onNear: (job: Job) => void }) {
  return (
    <li>
      <Link href={jobHref(run, job.id)} aria-current={current ? "page" : undefined} onPointerDown={() => onNear(job)} title={job.name} className={cn(ROW, cell ? "pl-[calc(var(--gutter)+1.375rem)]" : "pl-(--gutter)")}>
        <JobGlyph job={job} />
        <span className={cn("min-w-0 flex-1 truncate", job.attempt ? "" : "text-muted-foreground")}>{label}</span>
        <span className="shrink-0 text-muted-foreground">
          <Took job={job} />
        </span>
      </Link>
    </li>
  );
}

export const JobGlyph = ({ job }: { job: Job }) => (isLive(job.state) ? <LiveGlyph state={job.state} since={job.timestamps.leased_ms} usual={job.usual_ms} size={12} label /> : <StateGlyph state={shownState(job)} size={12} label />);

/** How long a job has taken, or takes until now. */
export function Took({ job: { state, timestamps } }: { job: Job }) {
  const { leased_ms, terminal_ms } = timestamps;
  if (leased_ms === null) return null;
  return isLive(state) ? <Elapsed since={leased_ms} /> : terminal_ms === null ? null : clock(terminal_ms - leased_ms);
}

/** The same as a menu, for a phone. */
export function columnMenu(run: Run, choose: (href: ReturnType<typeof jobHref>) => void): MenuEntry[] {
  const entry = ({ job, label }: Entry): MenuEntry => ({ label, icon: <StateGlyph state={shownState(job)} size={12} />, hint: <Took job={job} />, onSelect: () => choose(jobHref(run.id, job.id)) });
  return [
    { label: "Summary", icon: <ChartNoAxesColumnIcon />, onSelect: () => choose(summaryHref(run.id)) },
    "separator",
    ...columnOf(run.jobs).flatMap((item) => (item.kind === "job" ? [entry(item.entry)] : [{ heading: item.name }, ...item.cells.map(entry)])),
  ];
}
