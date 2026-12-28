import type { WorkerJob, WorkerJobs } from "@/api/work.ts";
import { lookOf } from "../../lib/states.ts";

/** What a worker did in the last half hour, drawn and counted. */
export const SPAN_MS = 30 * 60_000;
export const BINS = 30;

/** A job on the lanes of its machine: when it held cores, and which. */
export interface Box {
  job: WorkerJob;
  /** Shares of the axis, 0 to 1. */
  from: number;
  to: number;
  /** In cores from the top. */
  top: number;
  cores: number;
}

/** Puts every job on the first cores that were free when it began. Which ones it really had, nobody records. */
export function boxesOf(jobs: WorkerJob[], now: number, span = SPAN_MS): Box[] {
  const since = now - span;
  let held: { top: number; end: number; until: number }[] = [];
  return jobs.toSorted((a, b) => a.from_ms - b.from_ms).flatMap((job): Box[] => {
    const until = job.to_ms ?? Number.POSITIVE_INFINITY;
    if (until <= since) return [];
    held = held.filter((each) => each.until > job.from_ms);
    const cores = Math.max(0.1, job.cpu_millis / 1000);
    let top = 0;
    for (const each of held) {
      if (each.top - top >= cores - 1e-6) break;
      top = Math.max(top, each.end);
    }
    held.push({ top, end: top + cores, until });
    held.sort((a, b) => a.top - b.top);
    return [{ job, from: Math.max(0, (job.from_ms - since) / span), to: Math.min(1, (Math.min(until, now) - since) / span), top, cores }];
  });
}

/** What a list says of the half hour, small enough for forty machines. */
export interface Past {
  /** Cores that jobs held, on the average of each minute. */
  busy: number[];
  now: { name: string; repository: string; run: string }[];
  /** Jobs that ended, and those of them that failed through no fault of their own. */
  ended: number;
  broken: number;
  others: number;
}

export function pastOf({ jobs, now_ms, others }: WorkerJobs): Past {
  const since = now_ms - SPAN_MS;
  const bin = SPAN_MS / BINS;
  const busy = Array<number>(BINS).fill(0);
  for (const { from_ms, to_ms, cpu_millis } of jobs) {
    const [from, to] = [Math.max(0, from_ms - since) / bin, Math.min(SPAN_MS, (to_ms ?? now_ms) - since) / bin];
    for (let i = Math.floor(from); i < Math.min(BINS, to); i++) busy[i]! += (Math.max(0, Math.min(i + 1, to) - Math.max(i, from)) * cpu_millis) / 1000;
  }
  const over = jobs.filter(({ to_ms, state }) => to_ms !== null && state !== null);
  return {
    busy: busy.map((cores) => Math.round(cores * 10) / 10),
    now: jobs.filter(({ to_ms }) => to_ms === null).map(({ name, repository, run }) => ({ name, repository: repository.name, run })),
    ended: over.length,
    broken: over.filter(({ state }) => lookOf(state!) === "infra").length,
    others: others.jobs,
  };
}

/** So many jobs of a machine must have run elsewhere too before its speed is compared. */
const LEAST = 3;
const median = (all: number[]) => all.toSorted((a, b) => a - b)[Math.floor((all.length - 1) / 2)]!;

/**
 * How many times as long a machine's jobs took as the same jobs on the others, by worker. Only where that is much more
 * and there is enough to compare: a job also takes longer for what changed in it.
 */
export function pacesOf(all: { worker: string; jobs: WorkerJob[] }[]): Map<string, number> {
  const took = new Map<string, { worker: string; ms: number }[]>();
  for (const { worker, jobs } of all) {
    for (const { state, repository, name, from_ms, to_ms } of jobs) {
      if (state !== "passed" || to_ms === null) continue;
      const key = `${repository.tenant}/${repository.name}/${name}`;
      took.set(key, [...(took.get(key) ?? []), { worker, ms: to_ms - from_ms }]);
    }
  }
  const sums = new Map<string, { n: number; here: number; there: number }>();
  for (const each of took.values()) {
    for (const { worker, ms } of each) {
      const elsewhere = each.filter((other) => other.worker !== worker);
      if (elsewhere.length < 2) continue;
      const sum = sums.get(worker) ?? { n: 0, here: 0, there: 0 };
      sums.set(worker, { n: sum.n + 1, here: sum.here + ms, there: sum.there + median(elsewhere.map((other) => other.ms)) });
    }
  }
  return new Map([...sums].flatMap(([worker, { n, here, there }]): [string, number][] => (n >= LEAST && here >= there * 1.3 && here - there >= n * 10_000 ? [[worker, Math.round((here / there) * 10) / 10]] : [])));
}
