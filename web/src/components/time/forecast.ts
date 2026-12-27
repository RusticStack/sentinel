import type { Pipeline, Run } from "@/api/types.ts";
import { isFailure, isLive } from "../../lib/states.ts";

/** Where a job that is not over will be on the axis of its run, if it takes as long as it usually does. */
export interface Plan {
  from: number;
  to: number;
}

/**
 * The plans of a run at `at`, by job. A job whose usual time is not known has none, and neither has what waits for it;
 * nor has a job that needs one that failed, because it will be skipped.
 */
export function forecast(run: Run, pipeline: Pipeline | null, at: number): Map<string, Plan> {
  const jobs = new Map(run.jobs.map((job) => [job.name, job]));
  const needs = new Map(pipeline?.jobs.map((job) => [job.name, job.needs]));
  const plans = new Map<string, Plan>();
  const ends = new Map<string, number | null>();
  const endOf = (name: string): number | null => {
    const known = ends.get(name);
    if (known !== undefined) return known;
    ends.set(name, null);
    const job = jobs.get(name);
    let end: number | null = null;
    if (job?.terminal) end = isFailure(job.state) || job.state === "canceled" ? null : Math.max(0, (job.timestamps.terminal_ms ?? 0) - run.queued_ms);
    else if (job && job.usual_ms !== null) {
      const { queued_ms, leased_ms } = job.timestamps;
      if (isLive(job.state) && leased_ms !== null) {
        const from = Math.max(0, leased_ms - run.queued_ms);
        plans.set(job.id, { from, to: from + job.usual_ms });
        end = Math.max(at, from + job.usual_ms);
      } else {
        const before = needs.get(name)?.map(endOf) ?? (job.state === "blocked" ? [null] : []);
        if (before.every((each) => each !== null)) {
          const from = Math.max(at, queued_ms === null ? 0 : queued_ms - run.queued_ms, ...before);
          end = from + job.usual_ms;
          plans.set(job.id, { from, to: end });
        }
      }
    }
    ends.set(name, end);
    return end;
  };
  for (const { name } of run.jobs) endOf(name);
  return plans;
}
