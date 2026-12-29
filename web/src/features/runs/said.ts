/** What only the page of a run says: the lists load the names beside this, and not these. */
import type { Actor, EarlierAttempt, Job } from "@/api/types.ts";
import { shortId } from "../../lib/format.ts";
import { isFailure } from "../../lib/states.ts";

/** What became of the jobs of a run that did not pass: "in 1 of 4 jobs, 1 skipped". Empty when it had only one. */
export function tallyOf(jobs: Pick<Job, "state">[]): string {
  if (jobs.length < 2) return "";
  const count = (is: (state: string) => boolean) => jobs.filter(({ state }) => is(state)).length;
  const [failed, allowed, passed, skipped, canceled] = [count(isFailure), ...["allowed_failure", "passed", "skipped", "canceled"].map((is) => count((state) => state === is))] as [number, number, number, number, number];
  const first = failed || allowed ? ` in ${failed || allowed} of ${jobs.length} jobs` : passed ? ` after ${passed} of ${jobs.length} jobs had passed` : "";
  return [first, failed && allowed ? `${allowed} allowed to fail` : "", failed && canceled ? `${canceled} canceled` : "", failed && skipped ? `${skipped} skipped` : ""].filter(Boolean).join(", ");
}

export const nameOf = ({ display_name, user_id }: Actor) => display_name ?? shortId(user_id);

/** How an attempt came about. Null of a first one, which the run itself started. */
export function causeOf({ started_by }: Pick<EarlierAttempt, "started_by">, number: number): string | null {
  if (started_by) return `run again by ${nameOf(started_by)}`;
  return number > 1 ? "ran again by itself after a fault" : null;
}

/** Of a job that ended by itself and not by a step. */
const CLASSES: Record<string, string> = { out_of_memory: "out_of_memory", execution_timeout: "timed_out", queue_timeout: "timed_out", resource_lock: "timed_out", command_signaled: "signaled" };
/** How a job ended whose failure is allowed, in the words of a step. */
export const endedAs = ({ failure_class, failure }: Pick<Job, "failure_class" | "failure">) => (failure_class ? CLASSES[failure_class] : failure?.step?.outcome);
