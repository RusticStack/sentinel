import type { Job, JobTimes, Pipeline, Run } from "@/api/types.ts";
import { duration } from "../../lib/format.ts";

export type Phase = "waiting" | "preparing" | "running" | "finishing";

export interface Segment {
  phase: Phase;
  from: number;
  to: number;
}

/** The phases a job went through; the last one of an unfinished job reaches to `now`. */
export function segments(times: JobTimes, now: number): Segment[] {
  const starts: [Phase, number | null][] = [
    ["waiting", times.queued_ms],
    ["preparing", times.leased_ms ?? times.preparing_ms],
    ["running", times.running_ms],
    ["finishing", times.finalizing_ms],
  ];
  const known = starts.filter((start): start is [Phase, number] => start[1] !== null);
  return known.map(([phase, from], i) => {
    const to = known[i + 1]?.[1] ?? times.terminal_ms ?? now;
    // The browser's clock may be behind the controller's; a phase never ends before it began.
    return { phase, from, to: Math.max(from, to) };
  });
}

/** How long the job had a machine, or null while it has none. */
export function busyFor(times: JobTimes, now: number): number | null {
  const from = times.leased_ms ?? times.preparing_ms ?? times.running_ms;
  return from === null ? null : Math.max(0, (times.terminal_ms ?? now) - from);
}

/** The whole run on the clock, from its creation to its last job's end. */
export function span(run: Run, finished: boolean, now: number): { from: number; to: number } {
  let to = finished ? 0 : now;
  for (const { timestamps } of run.jobs) if (timestamps.terminal_ms) to = Math.max(to, timestamps.terminal_ms);
  return { from: run.created_ms, to: Math.max(to, run.created_ms + 1000) };
}

const STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 28800, 86400];

/** Round moments for the axis, few enough that their labels never touch. */
export function ticks(length: number): { at: number; label: string }[] {
  const step = (STEPS.find((seconds) => length / (seconds * 1000) <= 5) ?? 86400) * 1000;
  const out: { at: number; label: string }[] = [];
  // The last label is written before its line, so one that would start past the end is left out.
  for (let at = step; at < length * 0.97; at += step) out.push({ at, label: tick(at) });
  return out;
}

function tick(ms: number): string {
  const seconds = ms / 1000;
  if (seconds < 60) return `${seconds} s`;
  if (seconds < 3600) return seconds % 60 ? `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}` : `${seconds / 60} min`;
  return seconds % 3600 ? `${Math.floor(seconds / 3600)} h ${(seconds % 3600) / 60}` : `${seconds / 3600} h`;
}

/** The bar in words, for people who do not see it. */
export function describe(parts: Segment[]): string {
  const NAMES: Record<Phase, string> = { waiting: "Waited", preparing: "prepared", running: "ran", finishing: "finished up" };
  const text = parts.map(({ phase, from, to }) => `${NAMES[phase]} ${duration(to - from)}`).join(", ");
  return text && `${text.charAt(0).toUpperCase()}${text.slice(1)}.`;
}

/** The jobs a waiting job still waits for. */
export function waitsFor(job: Job, run: Run, pipeline: Pipeline | null): string[] {
  if (job.state !== "blocked") return [];
  const needs = pipeline?.jobs.find(({ name }) => name === job.name)?.needs ?? [];
  return needs.filter((need) => run.jobs.some(({ name, terminal }) => name === need && !terminal));
}
