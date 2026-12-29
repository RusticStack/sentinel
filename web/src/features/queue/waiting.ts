import type { Work } from "@/api/aggregate.ts";
import type { RunSummary } from "@/api/types.ts";
import type { QueuedJob, WaitReason } from "@/api/work.ts";
import { capital, inWords } from "../../lib/in-words.ts";
import { faultOf } from "../runs/fault.ts";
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
  const rank = (job: Waiting["jobs"][number]) => (job.stuck ? 0 : ["dependency", "approval"].includes(job.reason.code) ? 2 : 1);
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

export interface Reason {
  key: string;
  reason: WaitReason;
  stuck: boolean;
  names: string[];
  /** What ended their last attempt, where they run again by themselves. */
  fault: string | null;
}

/** The jobs that wait for the same, in the order of `jobs`. */
export function reasonsOf(jobs: Waiting["jobs"]): Reason[] {
  const by = new Map<string, Reason>();
  for (const { name, reason, stuck, fault: ended } of jobs) {
    const fault = ended ? faultOf(ended).title : null;
    const key = `${reason.text}\n${fault ?? ""}`;
    const same = by.get(key);
    if (same) same.names.push(name);
    else by.set(key, { key, reason, stuck, names: [name], fault });
  }
  return [...by.values()];
}

const IN_NAME = /[\p{L}\p{N}_.-]/u;
/**
 * The words of a reason, cut at the workers it names. The names stand at its end, where a label of the same name does
 * not. The worker that comes nearest is added where the words leave it out.
 */
export function wordsOf({ text, closest, workers = [] }: WaitReason): { text: string; worker?: string }[] {
  const found: { at: number; name: string; id: string }[] = [];
  for (const { id, name } of closest ? [closest, ...workers] : workers) {
    if (!name) continue;
    let at = text.lastIndexOf(name);
    while (at > 0 && (IN_NAME.test(text[at - 1]!) || IN_NAME.test(text[at + name.length] ?? " "))) at = text.lastIndexOf(name, at - 1);
    if (at > 0) found.push({ at, name, id });
  }
  const words: { text: string; worker?: string }[] = [];
  let end = 0;
  for (const { at, name, id } of found.sort((a, b) => a.at - b.at)) {
    if (at < end) continue;
    words.push({ text: text.slice(end, at) }, { text: name, worker: id });
    end = at + name.length;
  }
  words.push({ text: text.slice(end) });
  if (closest?.name && !found.some(({ id }) => id === closest.id)) words.push({ text: "; the closest is " }, { text: closest.name, worker: closest.id });
  return words.filter((part) => part.text);
}
