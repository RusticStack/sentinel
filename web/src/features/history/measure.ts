import type { JobShape, RunSummary } from "@/api/types.ts";
import { isFailure } from "../../lib/states.ts";
import { differs } from "../runs/compare.ts";
import { tookOf } from "../runs/names.ts";

/** What the newest runs of a repository say about its speed, its waits and its failures. Everything counts from the oldest run to the newest. */

/** A length, and the run it belongs to. */
export interface Point {
  run: RunSummary;
  ms: number;
}

const sorted = (values: number[]) => values.toSorted((a, b) => a - b);
/** The value that a share of all stay within, by the nearest rank. Null for none. */
export const withinOf = (values: number[], share: number) => sorted(values)[Math.max(0, Math.ceil(values.length * share) - 1)] ?? null;
export const medianOf = (values: number[]) => withinOf(values, 0.5);

/** Fewer than this on either side of a turn are chance. */
const LEAST = 8;
/** The share of the spread that a turn has to explain. Cutting a row that only scatters explains a few hundredths. */
const EXPLAINS = 0.12;

export interface Turn {
  /** Medians before and since. */
  before: number;
  after: number;
  by: number;
  /** The first run at the new length. */
  at: Point;
  /** Where it is among the points. */
  index: number;
}

/** How far `values` are from their median, all together, for every beginning of them. */
function spreads(values: number[]): number[] {
  const low: number[] = [];
  const high: number[] = [];
  let [sumLow, sumHigh] = [0, 0];
  const insert = (list: number[], value: number) => {
    let at = list.length;
    while (at > 0 && list[at - 1]! > value) at--;
    list.splice(at, 0, value);
  };
  return values.map((value) => {
    if (!low.length || value <= low.at(-1)!) {
      insert(low, value);
      sumLow += value;
    } else {
      insert(high, value);
      sumHigh += value;
    }
    if (low.length > high.length + 1) {
      const moved = low.pop()!;
      high.unshift(moved);
      sumLow -= moved;
      sumHigh += moved;
    } else if (high.length > low.length) {
      const moved = high.shift()!;
      low.push(moved);
      sumHigh -= moved;
      sumLow += moved;
    }
    const middle = low.at(-1)!;
    return middle * low.length - sumLow + sumHigh - middle * high.length;
  });
}

/** Where the length changed for good: the cut that leaves the least spread on its two sides. Null when nobody would call the sides different. */
export function turnOf(points: Point[]): Turn | null {
  if (points.length < 2 * LEAST) return null;
  const values = points.map(({ ms }) => ms);
  const ahead = spreads(values);
  const behind = spreads(values.toReversed()).reverse();
  let index = LEAST;
  const left = (i: number) => ahead[i - 1]! + behind[i]!;
  for (let i = LEAST; i <= values.length - LEAST; i++) if (left(i) < left(index)) index = i;
  // Better still nearer the end: what changed did so in too few runs to tell, and this cut would name the wrong one.
  if ((index === LEAST && left(index - 1) < left(index)) || (index === values.length - LEAST && left(index + 1) < left(index))) return null;
  const whole = ahead.at(-1)!;
  if (!whole || left(index) > whole * (1 - EXPLAINS)) return null;
  const [before, after] = [medianOf(values.slice(0, index))!, medianOf(values.slice(index))!];
  const by = differs(after, before);
  return by === null ? null : { before, after, by, at: points[index]!, index };
}

/** What it takes now: since the turn, if there was one. */
export const levelOf = (points: Point[], turn: Turn | null) => turn?.after ?? medianOf(points.map(({ ms }) => ms));

/** Pipelines by how many of the runs are theirs. A repository's checks and its nightly build do not mix into one length. */
export function pipelinesOf(runs: RunSummary[]): (string | null)[] {
  const counts = new Map<string | null, number>();
  for (const { pipeline } of runs) counts.set(pipeline, (counts.get(pipeline) ?? 0) + 1);
  return [...counts].sort((a, b) => b[1] - a[1]).map(([name]) => name);
}

export interface JobSpeed {
  name: string;
  points: Point[];
  turn: Turn | null;
  /** What it takes now: since the turn, if there was one. */
  median: number;
  within: number;
  /** The median of what the worker did before the first step. */
  ready: number | null;
}

/** Of each job that passed, slowest first: one that failed ended early. `runs` are the oldest first. */
export function speedOf(runs: RunSummary[]): JobSpeed[] {
  const jobs = new Map<string, { points: Point[]; ready: (number | null)[] }>();
  for (const run of runs) {
    for (const [name, state, , start, work, end] of run.jobs ?? []) {
      if (state !== "passed" || start === null || end === null) continue;
      const job = jobs.get(name) ?? { points: [], ready: [] };
      job.points.push({ run, ms: end - start });
      job.ready.push(work === null ? null : work - start);
      jobs.set(name, job);
    }
  }
  return [...jobs]
    .map(([name, { points, ready }]) => {
      const turn = turnOf(points);
      const now = points.slice(turn?.index ?? 0).map(({ ms }) => ms);
      return { name, points, turn, median: medianOf(now)!, within: withinOf(now, 0.95)!, ready: medianOf(ready.slice(turn?.index ?? 0).filter((ms) => ms !== null)) };
    })
    .sort((a, b) => b.median - a.median);
}

/** The turn of the job that made the runs turn. A job is measured without its wait for a worker, which comes and goes, so it tells the run where it began more exactly than the whole does. */
export function causeOf(turn: Turn, jobs: JobSpeed[], runs: RunSummary[]): Turn {
  const near = jobs.flatMap(({ turn: own }) => (own && own.by > 0 === turn.by > 0 && Math.abs(runs.indexOf(own.at.run) - runs.indexOf(turn.at.run)) <= LEAST ? [own] : []));
  return near.sort((a, b) => Math.abs(b.by) - Math.abs(a.by))[0] ?? turn;
}

/** From its queue to its last job, of each run that got through: a failure that is allowed stops no other job, and the controller's usual time counts those runs too. */
export const lengthsOf = (runs: RunSummary[]): Point[] =>
  runs.flatMap((run) => {
    const ms = tookOf(run);
    return (run.state === "passed" || run.state === "allowed_failure") && ms !== null ? [{ run, ms }] : [];
  });

export interface Waits {
  /** The longest wait of a job in each run. */
  runs: Point[];
  /** Of all jobs together. */
  median: number | null;
  within: number | null;
  /** Jobs that waited longer than a minute. */
  long: number;
  count: number;
  jobs: { name: string; count: number; median: number; within: number; longest: Point }[];
}

/** From when a job could start until it had a worker. What still waits has no length yet. */
export function waitsOf(runs: RunSummary[]): Waits {
  const jobs = new Map<string, Point[]>();
  const longest: Point[] = [];
  for (const run of runs) {
    let most: number | null = null;
    for (const [name, , ready, start] of run.jobs ?? []) {
      if (ready === null || start === null) continue;
      const ms = Math.max(0, start - ready);
      most = Math.max(most ?? 0, ms);
      const points = jobs.get(name);
      if (points) points.push({ run, ms });
      else jobs.set(name, [{ run, ms }]);
    }
    if (most !== null) longest.push({ run, ms: most });
  }
  const all = [...jobs.values()].flat().map(({ ms }) => ms);
  return {
    runs: longest,
    median: medianOf(all),
    within: withinOf(all, 0.95),
    long: all.filter((ms) => ms > 60_000).length,
    count: all.length,
    jobs: [...jobs]
      .map(([name, points]) => {
        const lengths = points.map(({ ms }) => ms);
        return { name, count: points.length, median: medianOf(lengths)!, within: withinOf(lengths, 0.95)!, longest: points.reduce((a, b) => (b.ms > a.ms ? b : a)) };
      })
      .sort((a, b) => b.within - a.within || b.median - a.median),
  };
}

export interface Trouble {
  key: string;
  /** Runs whose first failed job failed like this, the oldest first. */
  runs: RunSummary[];
  job: string;
  standing: Standing;
}

/** Whether it still fails, on the branch where it failed last. */
export type Standing =
  /** Without a run before it that passed, the runs that were read do not go back far enough. */
  | { is: "failing"; branch: string; since: RunSummary; before: RunSummary | null; times: number }
  | { is: "over"; branch: string; by: RunSummary }
  /** Failed, passed and failed again on one branch. */
  | { is: "returning"; branch: string; times: number }
  | { is: "proposed"; pulls: number[] };

const jobIn = (run: RunSummary, name: string): JobShape | undefined => run.jobs?.find(([job]) => job === name);
/** Runs that ended by themselves, and so say something about the code. */
export const judgedOf = (runs: RunSummary[]) => runs.filter(({ state }) => state === "passed" || state === "allowed_failure" || isFailure(state));

/** Failed runs by what failed, most first. Equal failures are told by the controller, within one answer. */
export function troublesOf(runs: RunSummary[], branchOf: (run: RunSummary) => string | null): Trouble[] {
  const groups = new Map<string, { job: string; runs: RunSummary[] }>();
  for (const run of runs) {
    if (!isFailure(run.state)) continue;
    const failed = run.failure?.job.name ?? run.jobs?.find(([, state]) => isFailure(state))?.[0];
    if (!failed) continue;
    // The controller tells failures apart by their output alone, and two jobs can print the same.
    const key = `${failed} ${run.failure?.group ?? run.state}`;
    const group = groups.get(key) ?? { job: failed, runs: [] };
    group.runs.push(run);
    groups.set(key, group);
  }
  return [...groups]
    .map(([key, { job, runs: own }]) => ({ key, job, runs: own, standing: standingOf(runs, own, job, branchOf) }))
    .sort((a, b) => b.runs.length - a.runs.length || b.runs.at(-1)!.created_ms - a.runs.at(-1)!.created_ms);
}

function standingOf(all: RunSummary[], own: RunSummary[], job: string, branchOf: (run: RunSummary) => string | null): Standing {
  const direct = own.filter(({ pr }) => pr === null);
  const last = direct.at(-1);
  const branch = last && branchOf(last);
  if (!last || !branch) return { is: "proposed", pulls: [...new Set(own.flatMap(({ pr }) => (pr === null ? [] : [pr])))].reverse() };
  const there = all.filter((run) => run.pr === null && run.pipeline === last.pipeline && branchOf(run) === branch);
  const verdicts = there.flatMap((run) => {
    const state = jobIn(run, job)?.[1];
    return state === "passed" || (state && isFailure(state)) ? [{ run, passed: state === "passed" }] : [];
  });
  const at = verdicts.findIndex(({ run }) => run === last);
  const next = verdicts.slice(at + 1).find(({ passed }) => passed);
  let first = at;
  while (first > 0 && !verdicts[first - 1]!.passed) first--;
  const times = direct.filter((run) => branchOf(run) === branch).length;
  if (own.some((run) => run.pr === null && verdicts.findIndex((each) => each.run === run) >= 0 && verdicts.findIndex((each) => each.run === run) < first)) return { is: "returning", branch, times };
  if (next) return { is: "over", branch, by: next.run };
  return { is: "failing", branch, since: verdicts[first]?.run ?? last, before: verdicts[first - 1]?.run ?? null, times: verdicts.length - Math.max(0, first) };
}
