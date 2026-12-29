/** What the timeline of a run shows, worked out from the run: rows, the time each covers, and what they waited for. */
import type { AttemptId, AttemptSteps, Job, Pipeline, Run, StepOutcome } from "@/api/types.ts";
import { cellOf, MATRIX } from "../../features/runs/failures.ts";
import { listed } from "../../features/runs/names.ts";
import { type Look, isFailure, isLive, isOver, lookOf } from "../../lib/states.ts";
import type { Lane } from "./lanes.ts";

export type Filter = "all" | "failed" | "running" | "not-run";

/** A job's place on the axis of its run, in milliseconds since the run was put to work. */
export interface Bar extends Lane {
  /** Its steps were over, and what follows them began. */
  wrap: number | null;
}

export interface Span {
  kind: "wait" | "setup" | "step" | "wrap";
  name: string;
  from: number | null;
  /** Null: it goes on, or nothing is known. */
  to: number | null;
  /** Of a step, once the attempt has reported it. */
  outcome: StepOutcome | null;
  /** Of a failure that is allowed: how the step ended. */
  allowed?: StepOutcome;
  /** What was measured inside it, longest name first shown as it is. */
  parts?: { name: string; ms: number }[];
}

interface Common {
  value: string;
  level: number;
  children?: Row[];
}
export type Row = Common &
  (
    | { kind: "job"; job: Job; bar: Bar; label: string; cell: boolean; note: string | null }
    | { kind: "group"; name: string; jobs: Job[]; lanes: Lane[]; failed: number; state: string }
    | { kind: "span"; job: Job; span: Span }
    | { kind: "more"; group: string; left: number }
  );

export function barOf(job: Job, since: number): Bar {
  const { queued_ms, leased_ms, running_ms, finalizing_ms, terminal_ms } = job.timestamps;
  const old = terminal_ms !== null && terminal_ms < since;
  const at = (ms: number | null) => (ms === null || old ? null : Math.max(0, ms - since));
  return { name: job.name, look: lookOf(job.state), ready: at(queued_ms), start: at(leased_ms), work: at(running_ms), wrap: at(finalizing_ms), end: at(terminal_ms) };
}

const PARTS: Record<string, string> = { checkout: "checkout", image_pull: "image", container_start: "container", services: "services" };
/** Shorter than this the end of a job is not worth a row. */
const WRAP_MS = 100;

/** The parts of a job in their order. The steps are known from the pipeline before the attempt has reported them. */
export function spansOf(bar: Bar, steps: AttemptSteps | null, planned: string[]): Span[] {
  const out: Span[] = [];
  const { ready, start, work, wrap, end } = bar;
  if (ready !== null && start !== null) out.push({ kind: "wait", name: "wait for a worker", from: ready, to: start, outcome: null });
  if (start === null) return out;
  const told = steps?.present ? steps : null;
  const parts = Object.entries(PARTS).flatMap(([key, name]) => (told?.timings_ns[key] ? [{ name, ms: told.timings_ns[key] / 1e6 }] : []));
  out.push({ kind: "setup", name: "setup", from: start, to: work ?? end, outcome: null, parts });
  let at = work;
  if (told) {
    for (const { id, outcome, allowed, duration_ns } of told.steps) {
      const ran = duration_ns !== undefined && at !== null && outcome !== "not_run" && outcome !== "skipped";
      const to = ran ? at! + duration_ns / 1e6 : null;
      out.push({ kind: "step", name: id, from: ran ? at : null, to, outcome, ...(allowed ? { allowed } : null) });
      if (to !== null) at = to;
    }
  } else for (const name of planned) out.push({ kind: "step", name, from: null, to: null, outcome: null });
  if (wrap !== null && end !== null && end - wrap >= WRAP_MS) out.push({ kind: "wrap", name: "caches and artifacts", from: wrap, to: end, outcome: null });
  return out;
}

/** The jobs that `job` needed and that did not pass, or that it still waits for. */
export function heldBy(job: Job, run: Run, pipeline: Pipeline | null): string[] {
  const needs = pipeline?.jobs.find(({ name }) => name === job.name)?.needs ?? [];
  const held = needs.filter((need) => run.jobs.some(({ name, state, terminal }) => name === need && (job.state === "blocked" ? !terminal : !["passed", "allowed_failure"].includes(state))));
  const groups = held.map((name) => cellOf(name).group);
  // A whole matrix is one name.
  return [...new Set(held.map((name, i) => (groups.filter((group) => group === groups[i]).length >= MATRIX ? groups[i]! : name)))];
}

function skipped({ skip_reason }: Job, held: string[]): string {
  if (skip_reason === "paths") return "Skipped, no file changed that it is about";
  if (skip_reason === "condition") return "Skipped, its condition was false";
  if (skip_reason === "canceled") return "Skipped, the run was canceled";
  return held.length ? `Skipped, needed ${listed(held)}` : "Skipped";
}

/** Why a job has not begun, or never will. */
export function noteOf(job: Job, bar: Bar, run: Run, pipeline: Pipeline | null): string | null {
  if (bar.start !== null) return null;
  const asked = job.approval?.state;
  if (asked === "waiting") return "Waits for approval";
  if (asked === "refused") return `Refused by ${job.approval?.answered_by?.display_name ?? "somebody whose account is gone"}`;
  if (asked === "expired") return "Nobody approved it in time";
  const held = heldBy(job, run, pipeline);
  if (job.state === "blocked") return held.length ? `Waits for ${listed(held)}` : "Waits for other jobs";
  if (job.state === "skipped") return skipped(job, held);
  if (job.state === "canceled") return "Canceled before it began";
  if (isOver(job.state)) return "From an earlier round";
  return null;
}

const FITS: Record<Filter, (state: string) => boolean> = {
  all: () => true,
  failed: isFailure,
  running: isLive,
  "not-run": (state) => ["skipped", "blocked"].includes(state),
};
export const countOf = (jobs: Job[], filter: Filter) => jobs.filter(({ state }) => FITS[filter](state)).length;

/** Failed ones first, then as they began. */
const inOrder = (a: { job: Job; bar: Bar }, b: { job: Job; bar: Bar }) =>
  Number(isFailure(b.job.state)) - Number(isFailure(a.job.state)) || (a.bar.start ?? Infinity) - (b.bar.start ?? Infinity) || 0;

/** What several jobs of one name come to. */
export function togetherAs(jobs: Job[]): string {
  const states = jobs.map(({ state }) => state);
  return states.find(isFailure) ?? states.find(isLive) ?? states.find((state) => !isOver(state)) ?? (["allowed_failure", "passed"] as const).find((state) => states.includes(state)) ?? states[0]!;
}

/** The parts of the cells' names that differ, first the one that tells most of them apart: a name may be cut at its end. */
export function cellLabels(names: string[]): string[] {
  const cells = names.map((name) => cellOf(name).values!.split(", "));
  if (cells.some((cell) => cell.length !== cells[0]!.length)) return cells.map((cell) => cell.join(", "));
  const axes = cells[0]!.map((_, i) => ({ i, values: new Set(cells.map((cell) => cell[i])).size })).sort((a, b) => b.values - a.values);
  const telling = axes.filter(({ values }) => values > 1);
  return cells.map((cell) => (telling.length ? telling : axes).map(({ i }) => cell[i]).join(", "));
}

export const PAGE = 8;

export function rowsOf(run: Run, pipeline: Pipeline | null, steps: ReadonlyMap<AttemptId, AttemptSteps>, { filter = "all", shown = {} }: { filter?: Filter; /** How many cells of a matrix are listed. */ shown?: Record<string, number> } = {}): Row[] {
  const since = run.queued_ms;
  const names = new Map<string, Job[]>();
  for (const job of run.jobs) {
    const { group, values } = cellOf(job.name);
    if (values !== null) names.set(group, [...(names.get(group) ?? []), job]);
  }
  const row = (job: Job, level: number, label: string, cell: boolean): Row => {
    const bar = barOf(job, since);
    const planned = pipeline?.jobs.find(({ name }) => name === job.name)?.steps.map(({ id }) => id) ?? [];
    const spans = bar.start === null ? [] : spansOf(bar, (job.attempt && steps.get(job.attempt)) || null, planned);
    const children = spans.map((span, i): Row => ({ kind: "span", value: `${job.id}/${i}`, level: level + 1, job, span }));
    return { kind: "job", value: job.id, level, job, bar, label, cell, note: noteOf(job, bar, run, pipeline), ...(children.length ? { children } : null) };
  };
  const out: Row[] = [];
  const done = new Set<string>();
  for (const job of run.jobs) {
    const { group, values } = cellOf(job.name);
    const jobs = values === null ? [] : names.get(group)!;
    if (jobs.length < MATRIX) {
      if (FITS[filter](job.state)) out.push(row(job, 1, job.name, false));
      continue;
    }
    if (done.has(group)) continue;
    done.add(group);
    const fitting = jobs.filter(({ state }) => FITS[filter](state));
    if (!fitting.length) continue;
    const labels = new Map(cellLabels(jobs.map(({ name }) => name)).map((label, i) => [jobs[i]!.id, label]));
    const cells = fitting.map((each) => ({ job: each, bar: barOf(each, since) })).sort(inOrder);
    const listedNow = cells.slice(0, shown[group] ?? PAGE);
    const children = listedNow.map((each) => row(each.job, 2, labels.get(each.job.id)!, true));
    const left = cells.length - listedNow.length;
    if (left) children.push({ kind: "more", value: `${group}/more`, level: 2, group, left });
    out.push({ kind: "group", value: `group/${group}`, level: 1, name: group, jobs, lanes: jobs.map((each) => barOf(each, since)), failed: countOf(jobs, "failed"), state: togetherAs(jobs), children });
  }
  return out;
}

/** The rows on screen, top to bottom. */
export function visible(rows: Row[], open: ReadonlySet<string>): Row[] {
  return rows.flatMap((row) => (row.children && open.has(row.value) ? [row, ...visible(row.children, open)] : [row]));
}

/** For each job the one it waited for: of those it needed, the last to end. By id. */
export function neededBy(run: Run, pipeline: Pipeline | null): Map<string, { job: Job; at: number }> {
  const byName = new Map(run.jobs.map((job) => [job.name, job]));
  const out = new Map<string, { job: Job; at: number }>();
  for (const { name, needs } of pipeline?.jobs ?? []) {
    const job = byName.get(name);
    let last: { job: Job; at: number } | null = null;
    for (const need of needs) {
      const other = byName.get(need);
      const { end } = other ? barOf(other, run.queued_ms) : { end: null };
      if (other && end !== null && end >= (last?.at ?? 0)) last = { job: other, at: end };
    }
    if (job && last && barOf(job, run.queued_ms).ready !== null) out.set(job.id, last);
  }
  return out;
}
