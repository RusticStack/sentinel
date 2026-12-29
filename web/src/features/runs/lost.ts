import type { EarlierAttempt, Job } from "../../api/types.ts";
import { lookOf } from "../../lib/states.ts";

/**
 * The attempt that a fault of the machines ended and because of which the job runs again by itself, until it has ended.
 * Apart from `fault.ts`, which the page of a worker loads too.
 */
export function lostBefore(job: Job): EarlierAttempt | null {
  const [last] = job.earlier;
  return !job.terminal && !job.started_by && last && lookOf(last.state) === "infra" ? last : null;
}
