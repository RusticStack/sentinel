import type { Job } from "@/api/types.ts";
import { isLive } from "../../lib/states.ts";

export const SLOTS = 2;

/** What is worth watching first: what runs, what will run next, what has just ended. */
const rank = (job: Job) => (isLive(job.state) ? 0 : job.terminal ? (job.state === "skipped" ? 4 : 2) : job.state === "blocked" ? 3 : 1);

/**
 * The jobs that a run is watched by. One stays in its place for as long as it goes on, and after its end until another
 * runs that has no place: what somebody reads does not go away or change sides by itself.
 */
export function slotsOf(jobs: Job[], kept: string[]): string[] {
  const live = jobs.filter(({ state }) => isLive(state)).sort((a, b) => (a.timestamps.leased_ms ?? 0) - (b.timestamps.leased_ms ?? 0));
  if (kept.length) {
    const free = live.filter(({ id }) => !kept.includes(id));
    return kept.map((id) => (live.some((job) => job.id === id) ? id : (free.shift()?.id ?? id)));
  }
  return jobs
    .map((job, i) => ({ job, i }))
    .sort((a, b) => rank(a.job) - rank(b.job) || (rank(a.job) === 0 ? live.indexOf(a.job) - live.indexOf(b.job) : rank(a.job) === 2 ? b.job.timestamps.terminal_ms! - a.job.timestamps.terminal_ms! : a.i - b.i))
    .slice(0, SLOTS)
    .map(({ job }) => job.id);
}
