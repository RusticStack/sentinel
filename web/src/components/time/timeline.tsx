"use client";
import { type CSSProperties, type ReactNode, useMemo, useState } from "react";
import type { AttemptId, AttemptSteps, Job, Pipeline, Run } from "@/api/types";
import { LiveGlyph, StateGlyph } from "@/components/state";
import { Button } from "@/components/ui/button";
import { ChevronRightIcon, RotateCcwIcon, XIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { overUsual } from "@/features/runs/compare";
import { useOverTime } from "@/lib/clock";
import { clock, count, duration, NONE } from "@/lib/format";
import { logHref } from "@/lib/routes";
import { isFailure, isLive, isOver, stateLabel, TONE } from "@/lib/states";
import { cn } from "@/lib/utils";
import { axisFor, place } from "./axis";
import { Elapsed } from "./elapsed";
import { forecast, type Plan } from "./forecast";
import { isBad, WAIT_MS } from "./lanes";
import { type Bar, type Filter, neededBy, PAGE, type Row, rowsOf, type Span, visible } from "./rows";
import { AxisGrid, Ruler } from "./ruler";
import { Silhouette } from "./run-shape";
import { NowLine, RunningBar } from "./running-bar";
import { TreeGrid, TreeGridRow, type TreeRow, useStop } from "./tree-grid";

const JOB_PX = 36;
const SPAN_PX = 26;
const heightOf = (row: Row) => (row.kind === "span" ? SPAN_PX : JOB_PX);

/**
 * About how wide a name is with all that stands before it. Worked out from its letters and not measured, so that the
 * server draws the same columns and none of them moves while a run goes on.
 */
function widthOf(row: Row): number {
  if (row.kind === "group") return Math.max(74 + 7.8 * row.name.length + 130, ...row.children!.map(widthOf));
  if (row.kind !== "job") return 0;
  return row.cell ? 98 + 6.6 * row.label.length : 74 + 7.8 * row.label.length + (row.job.fence > 1 ? 66 : 0);
}

const COLUMNS = "grid grid-cols-[minmax(0,1fr)_auto] md:grid-cols-[var(--name)_minmax(0,1fr)_var(--time)] md:items-center";
/** Where the axis is: beside the names, and on a phone under them. */
const AXIS = "absolute inset-y-0 right-(--gutter) left-(--gutter) md:right-(--time) md:left-(--name)";

export interface TimelineProps {
  run: Run;
  pipeline: Pipeline | null;
  steps: ReadonlyMap<AttemptId, AttemptSteps>;
  /** Each has rows and open rows of its own: it is the `key` too. */
  filter: Filter;
  /** The whole axis, in milliseconds. */
  length: number;
  live: boolean;
  /** Rows that are open at first. */
  open: string[];
  /** Somebody opened a job whose steps are not here. */
  onOpen: (job: Job) => void;
  onRerun?: (job: Job) => void;
  onCancel?: (job: Job) => void;
  onLog: (job: Job) => void;
}

/** Every job of a run on one axis: what ran together, what waited, and what held the run up. */
export function Timeline({ run, pipeline, steps, filter, length, live, open: first, onOpen, onRerun, onCancel, onLog }: TimelineProps) {
  // Looking for the failed ones means wanting to see them.
  const [open, setOpen] = useState(() => (filter === "all" ? first : rowsOf(run, pipeline, steps, { filter }).flatMap((row) => (row.kind === "group" ? [row.value] : []))));
  const [shown, setShown] = useState<Record<string, number>>({});
  const tree = useMemo(() => rowsOf(run, pipeline, steps, { filter, shown }), [run, pipeline, steps, filter, shown]);
  const opened = useMemo(() => new Set(open), [open]);
  const rows = visible(tree, opened);
  const needed = useMemo(() => neededBy(run, pipeline), [run, pipeline]);
  const axis = axisFor([length / 1.02]);
  const goes = !isOver(run.state);
  // In few steps, so that what is late or waits for a worker does not creep.
  const grain = axis.axis / 40;
  const at = useOverTime((now) => (goes ? Math.ceil((now - run.queued_ms) / grain) * grain : 0), goes);
  const plans = useMemo(() => (goes ? forecast(run, pipeline, at) : null), [goes, run, pipeline, at]);

  const middle = new Map<string, number>();
  let y = 0;
  for (const row of rows) {
    middle.set(row.value, y + heightOf(row) / 2);
    y += heightOf(row);
  }
  /** Lines between a job and what it waited for, seen while the pointer or the focus is on either. */
  const linesOf = (job: Job) => {
    const own = middle.get(job.id)!;
    const of = (id: string, at: number) => (middle.has(id) ? [{ id, at, by: middle.get(id)! - own }] : []);
    const before = needed.get(job.id);
    return [...(before ? of(before.job.id, before.at) : []), ...[...needed].flatMap(([id, { job: need, at }]) => (need.id === job.id ? of(id, at) : []))];
  };

  const wide = useMemo(() => Math.max(...rowsOf(run, pipeline, steps).map(widthOf)), [run, pipeline, steps]);
  const byValue = new Map(rows.map((row) => [row.value, row]));
  const lines: TreeRow[] = placed(tree, opened);

  function toggle(value: string) {
    const row = byValue.get(value);
    if (row?.kind === "more") return setShown((all) => ({ ...all, [row.group]: (all[row.group] ?? PAGE) + PAGE }));
    if (!row?.children) return;
    const closes = open.includes(value);
    if (!closes && row.kind === "job") onOpen(row.job);
    setOpen(closes ? open.filter((each) => each !== value) : [...open, value]);
  }
  function enter(value: string) {
    const row = byValue.get(value);
    if ((row?.kind === "job" || row?.kind === "span") && row.job.attempt) onLog(row.job);
    else toggle(value);
  }

  return (
    <TreeGrid
      label="Jobs on a time axis"
      rows={lines}
      onToggle={toggle}
      onEnter={enter}
      style={{ "--longest": `${wide}px` } as CSSProperties}
      className="[--name:clamp(11rem,var(--longest),15rem)] [--time:4.5rem] lg:[--name:clamp(14.5rem,var(--longest),20.5rem)]"
    >
      <div role="row" className={cn(COLUMNS, "@container sticky top-(--sticky-top) z-10 h-7 border-b bg-well text-2xs text-faint")}>
        <div role="columnheader" className="pl-(--gutter) max-md:sr-only">Job</div>
        <div role="columnheader" className="h-full max-md:col-span-2 max-md:mx-(--gutter)">
          <span className="sr-only">Timeline</span>
          <Ruler {...axis} />
        </div>
        <div role="columnheader" className="pr-(--gutter) text-right max-md:sr-only">Time</div>
      </div>
      <div role="presentation" className="relative">
        <div aria-hidden="true" className={cn(AXIS, "max-md:hidden")}>
          <AxisGrid {...axis} />
        </div>
        {rows.map((row, i) => {
          const line = lines[i]!;
          if (row.kind === "span") return <SpanRow key={row.value} line={line} row={row} span={row.span} run={run} axis={axis.axis} />;
          if (row.kind === "more") return <MoreRow key={row.value} line={line} left={row.left} />;
          if (row.kind === "group") return <GroupRow key={row.value} line={line} row={row} axis={axis.axis} since={live ? run.queued_ms : null} />;
          return <JobRow key={row.value} line={line} row={row} run={run} axis={axis.axis} at={at} plan={plans?.get(row.job.id)} lines={linesOf(row.job)} onRerun={onRerun} onCancel={onCancel} />;
        })}
        <div aria-hidden="true" className={cn(AXIS, "pointer-events-none overflow-x-clip max-md:hidden")}>
          {run.usual_ms !== null && run.usual_ms <= axis.axis ? <span className="absolute inset-y-0 border-l border-dashed border-muted-foreground/60" style={{ left: place(run.usual_ms, axis.axis) }} /> : null}
          {live ? <NowLine since={run.queued_ms} span={axis.axis} /> : null}
        </div>
      </div>
      {run.usual_ms !== null && run.usual_ms <= axis.axis ? (
        <div aria-hidden="true" className="relative h-6 text-2xs text-faint">
          <div className={cn(AXIS, "border-t border-line-strong")}>
            <Under at={run.usual_ms / axis.axis}>Usually {clock(run.usual_ms)}</Under>
          </div>
        </div>
      ) : null}
    </TreeGrid>
  );
}

/** A word under a place on the axis, which stays between its ends. */
function Under({ at, children }: { at: number; children: ReactNode }) {
  const near = at < 0.12 ? "0%" : at > 0.88 ? "-100%" : "-50%";
  return (
    <span className="absolute top-1 whitespace-nowrap" style={{ left: place(at, 1), transform: `translateX(${near})` }}>
      {children}
    </span>
  );
}

/** The rows on screen with their places in the tree, in the order of `visible`. */
function placed(rows: Row[], open: ReadonlySet<string>): TreeRow[] {
  return rows.flatMap((row, i) => {
    const { value, level, children } = row;
    const line: TreeRow = { value, level, ...(children ? { open: open.has(value) } : null), place: i + 1, of: rows.length };
    return line.open ? [line, ...placed(children!, open)] : [line];
  });
}

/** The bar in words. */
function said(row: Row): string {
  if (row.kind === "more") return "";
  if (row.kind === "group") return `${row.jobs.length} jobs, ${row.failed} failed`;
  if (row.kind === "span") {
    const { from, to, outcome } = row.span;
    const how = outcome ? `${stateLabel(outcome)}. ` : "";
    return from === null ? how || "Not measured" : `${how}Starts at ${duration(from)}${to === null ? "" : `, takes ${duration(to - from)}`}`;
  }
  const { bar, job, note } = row;
  if (bar.start === null) return note ?? stateLabel(job.state);
  const waited = bar.ready !== null && bar.start - bar.ready > WAIT_MS ? `Waited ${duration(bar.start - bar.ready)} for a worker. ` : "";
  return `${waited}Starts at ${duration(bar.start)}${bar.end === null ? "" : `, takes ${duration(bar.end - bar.start)}`}`;
}

const ROW = "group/row relative border-t border-border/70 outline-offset-[-2px]! transition-colors first:border-t-0 hover:bg-muted/70";
const TIME = "pr-(--gutter) text-right whitespace-nowrap max-md:leading-9";
/** On a phone the bar has a line of its own under the name. */
const BAR = "relative max-md:order-last max-md:col-span-2 max-md:mx-(--gutter)";

function JobRow({ line, row, run, axis, at, plan, lines, onRerun, onCancel }: { line: TreeRow; row: Row & { kind: "job" }; run: Run; axis: number; /** The present, in large steps. */ at: number; plan: Plan | undefined; lines: { id: string; at: number; by: number }[]; onRerun?: (job: Job) => void; onCancel?: (job: Job) => void }) {
  const { job, bar, label, cell, note, children } = row;
  const stop = useStop(line.value);
  const bad = isFailure(job.state);
  const live = isLive(job.state) && bar.start !== null;
  const since = run.queued_ms + (bar.start ?? 0);
  const took = bar.end !== null && bar.start !== null ? bar.end - bar.start : null;
  const late = useOverTime((now) => (live && overUsual(now - since, job.usual_ms) !== null ? 1 : 0), live) === 1;
  const over = late || (job.state === "passed" && overUsual(took, job.usual_ms) !== null);
  const act = job.terminal ? onRerun && job.attempt && !["passed", "skipped"].includes(job.state) && (() => onRerun(job)) : onCancel && (() => onCancel(job));
  return (
    <TreeGridRow row={line} className={cn(ROW, COLUMNS, "min-h-9 cursor-default md:h-9")}>
      <div role="rowheader" className={cn("flex h-9 min-w-0 items-center gap-2 pr-2 md:pr-3", cell ? "pl-[calc(var(--gutter)+0.75rem)]" : "pl-[calc(var(--gutter)-0.5rem)]")}>
        {children ? <Indicator /> : <span className="w-5 shrink-0" />}
        {live ? <LiveGlyph state={job.state} since={since} usual={job.usual_ms} label /> : <StateGlyph state={job.state} label />}
        {/* What does not fit beside the name goes to a second line that nobody sees. */}
        <span className={cn("flex h-5 min-w-0 flex-1 flex-wrap items-center gap-x-2 overflow-hidden", act ? "md:group-focus-within/row:mr-6 md:group-hover/row:mr-6" : "")}>
          {job.attempt ? (
            <Link href={logHref(run.id, job.attempt, job.failure?.log_seq ? { seq: job.failure.log_seq } : undefined)} tabIndex={-1} title={job.name} className={cn("h-5 max-w-full underline-offset-3 hover:underline", cell ? "flex text-xs leading-5" : "truncate font-medium")}>
              {cell ? <Cell label={label} /> : label}
            </Link>
          ) : (
            <span title={job.name} className={cn("h-5 max-w-full text-muted-foreground", cell ? "flex text-xs leading-5" : "truncate font-medium")}>
              {cell ? <Cell label={label} /> : label}
            </span>
          )}
          {job.cancel_requested && live ? <span className="h-5 text-xs leading-5 text-faint">canceling</span> : null}
          {job.fence > 1 && job.attempt ? <span className="h-5 text-xs leading-5 text-faint">attempt {job.fence}</span> : null}
          {!cell && job.worker ? (
            <span className={cn("ml-auto h-5 max-w-full truncate text-xs leading-5 text-faint max-lg:hidden", act ? "group-focus-within/row:invisible group-hover/row:invisible" : "")} title={`Ran on ${job.worker.name}`}>
              {job.worker.name}
            </span>
          ) : null}
        </span>
        {act ? (
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label={job.terminal ? `Run ${job.name} again` : `Cancel ${job.name}`}
            data-tip={job.terminal ? "Run again" : "Cancel"}
            onClick={act}
            disabled={!job.terminal && job.cancel_requested}
            tabIndex={stop}
            className="absolute left-[calc(var(--name)-2.25rem)] opacity-0 group-focus-within/row:opacity-100 group-hover/row:opacity-100 max-md:static max-md:-my-0.5 max-md:-mr-2 max-md:opacity-100 pointer-coarse:opacity-100"
          >
            {job.terminal ? <RotateCcwIcon className="size-3.5" /> : <XIcon className="size-3.5" />}
          </Button>
        ) : null}
      </div>
      <div role="gridcell" className={cn(BAR, note ? "max-md:-mt-2 max-md:mb-1.5 max-md:h-5" : "max-md:mb-2.5 max-md:h-2", "md:h-full")}>
        {note ? null : <span className="sr-only">{said(row)}</span>}
        {plan || !note ? <JobBar bar={bar} plan={plan} run={run} axis={axis} at={at} beside={note !== null} /> : null}
        {note ? (
          <span className="absolute inset-0 flex items-center text-xs text-faint max-md:pl-11 md:right-(--right) md:left-(--left) md:px-2" style={plan ? beside(plan, axis) : ({ "--left": 0, "--right": 0 } as CSSProperties)}>
            <span title={note} className="truncate">{note}</span>
          </span>
        ) : null}
        {lines.map(({ id, at, by }) => (
          <span key={id} aria-hidden="true" className="pointer-events-none absolute z-5 w-px bg-muted-foreground opacity-0 group-focus-within/row:opacity-100 group-hover/row:opacity-100 max-md:hidden" style={{ left: place(at, axis), height: Math.abs(by), ...(by < 0 ? { bottom: "50%" } : { top: "50%" }) }} />
        ))}
      </div>
      <div role="gridcell" className={cn(TIME, bad ? cn("font-medium", TONE[bar.look]) : over ? "text-warn" : live ? "text-live" : took === null ? "text-faint" : "")} title={job.usual_ms !== null && (took !== null || !job.terminal) ? `Usually ${clock(job.usual_ms)}` : undefined}>
        {live ? <Elapsed since={since} /> : took !== null ? clock(took) : plan ? <><span className="sr-only">Usually </span>{clock(plan.to - plan.from)}</> : <Unknown state={job.state} />}
      </div>
    </TreeGridRow>
  );
}

/** The values of a cell. Its last one, mostly the number of a part, is what tells it from the others and stays whole. */
function Cell({ label }: { label: string }) {
  const at = label.lastIndexOf(", ");
  if (at < 0) return <span className="truncate">{label}</span>;
  return (
    <>
      <span className="min-w-0 truncate">{label.slice(0, at + 1)}</span>
      <span className="max-w-3/4 shrink-0 truncate pl-1">{label.slice(at + 2)}</span>
    </>
  );
}

const Unknown = ({ state }: { state: string }) => (
  <>
    <span aria-hidden="true">{NONE}</span>
    <span className="sr-only">{["skipped", "blocked", "queued"].includes(state) ? "none" : "not measured"}</span>
  </>
);

/** The row itself opens; this shows that it can. */
const Indicator = () => (
  <span aria-hidden="true" className="-mr-1 flex size-6 shrink-0 cursor-pointer items-center justify-center rounded-md text-faint hover:bg-accent hover:text-foreground group-data-open/row:[&>svg]:rotate-90">
    <ChevronRightIcon className="size-3.5" />
  </span>
);

const span = (from: number, to: number, axis: number) => ({ left: place(from, axis), width: `max(2px, ${place(to, axis)} - ${place(from, axis)})` });

/** The larger room before or after a planned bar, for a note. */
const beside = ({ from, to }: Plan, axis: number) => {
  const before = from >= axis - to;
  return { "--left": before ? 0 : place(to, axis), "--right": before ? `calc(100% - ${place(from, axis)})` : 0 } as CSSProperties;
};

/** A bar is its setup, its steps and what followed them, before it the wait for a worker, and under it the plan. */
function JobBar({ bar: { look, ready, start, work, wrap, end }, plan, run, axis, at, beside }: { bar: Bar; plan: Plan | undefined; run: Run; axis: number; at: number; /** A note has the only line of a phone. */ beside: boolean }) {
  const pieces: [from: number, to: number, look: string, name: string][] = [];
  if (start !== null && end !== null) {
    if (work !== null && work > start) pieces.push([start, work, "bg-trace-dim", "Setup and caches"]);
    const over = wrap ?? end;
    pieces.push([work ?? start, over, look === "infra" ? "bg-warn" : isBad(look) ? "bg-fail" : look === "canceled" ? "hatch" : "bg-trace", work === null ? "Setup" : "Steps"]);
    if (end > over) pieces.push([over, end, "bg-trace-dim", "Caches and artifacts"]);
  }
  return (
    <>
      {run.usual_ms !== null && run.usual_ms <= axis ? <span className="absolute -inset-y-1 w-px bg-line-strong md:hidden" style={{ left: place(run.usual_ms, axis) }} /> : null}
      {ready !== null && (start === null || start - ready > WAIT_MS) ? <span title={start === null ? "Waiting" : `Waiting ${clock(start - ready)}`} className="dotted-line absolute inset-y-0" style={span(ready, start ?? Math.max(ready, at), axis)} suppressHydrationWarning /> : null}
      {plan ? <span className={cn("absolute inset-y-0 rounded-sm bg-trace-dim/55 md:inset-y-3", beside ? "max-md:hidden" : "")} style={span(plan.from, plan.to, axis)} suppressHydrationWarning /> : null}
      {start !== null && end === null ? (
        <span className="absolute inset-y-0 right-0 overflow-hidden rounded-sm md:inset-y-3" style={{ left: place(start, axis) }}>
          <RunningBar since={run.queued_ms + start} span={axis - start} />
        </span>
      ) : null}
      {pieces.length ? (
        <span className="absolute inset-y-0 flex gap-px overflow-hidden rounded-sm md:inset-y-3" style={span(start!, end!, axis)}>
          {pieces.map(([from, to, look, name]) => (
            <span key={from} title={`${name} ${clock(to - from)}`} className={cn("h-full min-w-px", look)} style={{ flex: `${Math.max(1, to - from)} 0 0` }} />
          ))}
        </span>
      ) : null}
    </>
  );
}

function GroupRow({ line, row: { name, jobs, lanes, failed, state }, axis, since }: { line: TreeRow; row: Row & { kind: "group" }; axis: number; since: number | null }) {
  const from = Math.min(...lanes.map(({ start }) => start ?? Infinity));
  const to = lanes.every(({ end, start }) => end !== null || start === null) ? Math.max(...lanes.map(({ end }) => end ?? 0)) : null;
  return (
    <TreeGridRow row={line} className={cn(ROW, COLUMNS, "min-h-9 cursor-default md:h-9")}>
      <div role="rowheader" className="flex h-9 min-w-0 items-center gap-2 pr-3 pl-[calc(var(--gutter)-0.5rem)]">
        <Indicator />
        <StateGlyph state={state} label />
        <span className="min-w-0 truncate font-medium">{name}</span>
        <span className="shrink-0 text-xs text-faint">
          {count(jobs.length, "job")}
          {failed ? <span className="text-fail">, {failed} failed</span> : null}
        </span>
      </div>
      <div role="gridcell" className={cn(BAR, "max-md:mb-2.5 max-md:h-6 md:h-full")}>
        <span className="absolute inset-x-0 inset-y-0 md:inset-y-1.5">
          <Silhouette lanes={lanes} axis={axis} since={since} />
        </span>
      </div>
      <div role="gridcell" className={TIME}>{Number.isFinite(from) && to !== null ? clock(to - from) : ""}</div>
    </TreeGridRow>
  );
}

function MoreRow({ line, left }: { line: TreeRow; left: number }) {
  return (
    <TreeGridRow row={line} className={cn(ROW, "flex h-9 cursor-pointer items-center")}>
      <div role="rowheader" className="pl-[calc(var(--gutter)+2.5rem)] text-xs text-muted-foreground group-hover/row:text-foreground">
        Show {Math.min(PAGE, left)} more <span className="text-faint">of {left}</span>
      </div>
    </TreeGridRow>
  );
}

function SpanRow({ line, row, span: { kind, name, from, to, outcome, parts = [] }, run, axis }: { line: TreeRow; row: Row & { kind: "span" }; span: Span; run: Run; axis: number }) {
  const { job, level } = row;
  const bad = outcome !== null && isFailure(outcome);
  const never = outcome === "not_run" || outcome === "skipped";
  const inside = parts.map((part) => `${part.name} ${clock(part.ms)}`).join(", ");
  return (
    <TreeGridRow row={line} className={cn("group/row relative cursor-default text-xs outline-offset-[-2px]! hover:bg-muted/70", COLUMNS, "h-6.5")}>
      <div role="rowheader" className={cn("flex h-full min-w-0 items-center pr-3", level === 3 ? "pl-[calc(var(--gutter)+3.875rem)]" : "pl-[calc(var(--gutter)+2.625rem)]")}>
        {bad && job.attempt ? (
          <Link href={logHref(run.id, job.attempt, job.failure?.log_seq ? { seq: job.failure.log_seq } : undefined)} tabIndex={-1} title={name} className="min-w-0 truncate font-medium text-fail underline-offset-3 hover:underline">
            {name}
          </Link>
        ) : (
          <span title={name} className={cn("min-w-0 truncate", never ? "text-faint" : kind === "step" ? "" : "text-muted-foreground")}>
            {name}
          </span>
        )}
      </div>
      <div role="gridcell" className="relative h-full max-md:hidden">
        {never ? null : <span className="sr-only">{said(row)}</span>}
        {never ? (
          <span className="absolute inset-0 flex items-center pl-2 text-faint">{stateLabel(outcome)}</span>
        ) : from === null || to === null ? null : kind === "wait" ? (
          to - from > WAIT_MS ? <span className="dotted-line absolute inset-y-0" style={span(from, to, axis)} /> : null
        ) : (
          <>
            <span className={cn("absolute inset-y-[10px] rounded-sm", bad ? "bg-fail" : kind === "step" ? "bg-trace" : "bg-trace-dim")} style={span(from, to, axis)} />
            {inside && to / axis < 0.6 ? (
              <span className="absolute inset-y-0 right-0 flex items-center text-2xs text-faint" style={{ left: `calc(${place(to, axis)} + 0.5rem)` }}>
                <span className="truncate bg-background pr-1 group-hover/row:bg-transparent">{inside}</span>
              </span>
            ) : null}
          </>
        )}
      </div>
      <div role="gridcell" className={cn("pr-(--gutter) text-right leading-6.5 whitespace-nowrap", bad ? "text-fail" : "text-faint")}>{from !== null && to !== null ? clock(to - from) : <Unknown state={never ? "skipped" : ""} />}</div>
    </TreeGridRow>
  );
}
