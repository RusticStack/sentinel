import type { Work } from "@/api/aggregate.ts";
import type { RunSummary } from "@/api/types.ts";
import type { QueuedJob } from "@/api/work.ts";
import { capital, inWords } from "../../lib/in-words.ts";
import { isStuck } from "./stuck.ts";

export interface Waiting {
  run: string;
  /** Null when it is not among the runs in hand. */
  known: RunSummary | null;
  age_ms: number;
  jobs: (QueuedJob & { /** Waiting alone will not end it. */ stuck: boolean })[];
  /** A job of it waits for what only somebody can change. */
  stuck: boolean;
}

/** What waits, by run: first the ones that waiting will not start, then the oldest. In a run the most telling job first. */
export function waitingOf({ queue = [], pending, active }: Work): Waiting[] {
  const known = new Map([pending, active].flatMap((page) => (page?.ok ? page.value.runs : [])).map((run) => [run.id, run]));
  const runs = new Map<string, Waiting>();
  for (const job of queue.flatMap((answer) => (answer.ok ? answer.value.jobs : []))) {
    let waiting = runs.get(job.run);
    if (!waiting) runs.set(job.run, (waiting = { run: job.run, known: known.get(job.run) ?? null, age_ms: 0, jobs: [], stuck: false }));
    const stuck = isStuck(job.reason.code);
    waiting.jobs.push({ ...job, stuck });
    waiting.age_ms = Math.max(waiting.age_ms, job.age_ms);
    waiting.stuck ||= stuck;
  }
  const rank = (job: Waiting["jobs"][number]) => (job.stuck ? 0 : job.reason.code === "dependency" ? 2 : 1);
  for (const { jobs } of runs.values()) jobs.sort((a, b) => rank(a) - rank(b));
  return [...runs.values()].sort((a, b) => Number(b.stuck) - Number(a.stuck) || b.age_ms - a.age_ms);
}

/** The page in one sentence. `total`: also what is not listed. `unread`: a queue is missing from it. */
export function sentenceOf(total: number, waiting: Waiting[], unread = false): string {
  if (!total) return "Nothing waits";
  const stuck = waiting.reduce((sum, { jobs }) => sum + jobs.filter((job) => job.stuck).length, 0);
  // The answer is cut at its oldest jobs, so there may be more of these.
  const least = !unread && waiting.reduce((sum, { jobs }) => sum + jobs.length, 0) < total ? "at least " : "";
  return `${unread ? `At least ${inWords(total)}` : capital(inWords(total))} ${total === 1 ? "job waits" : "jobs wait"}${stuck ? `, ${least}${inWords(stuck)} ${stuck === 1 ? "needs" : "need"} somebody` : ""}`;
}
