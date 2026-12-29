import type { Actor, EarlierAttempt, Job, Run, RunSummary } from "@/api/types.ts";
import { refName, shortId, shortSha, words } from "../../lib/format.ts";
import { isFailure } from "../../lib/states.ts";

type Named = Pick<RunSummary, "subject" | "pipeline" | "ref" | "head_ref" | "pr" | "repository">;

export const placeOf = ({ repository }: Pick<Named, "repository">) => `${repository.tenant}/${repository.name}`;
/** The branch the change is on. */
export const branchOf = ({ head_ref, ref, pr }: Pick<Named, "head_ref" | "ref" | "pr">) => head_ref ?? (pr === null && ref !== null ? refName(ref) : null);

const STARTS: Record<string, string> = { push: "Push to", poll: "New commit on", schedule: "Scheduled run of", merge_group: "Merge queue of", tag: "Tag", manual: "Started by hand on" };

/**
 * What a run is called everywhere. A scheduled one is known by the pipeline that is scheduled, any other by what its
 * commit says; without either, how it began and where.
 */
export function titleOf(run: Named & Partial<Pick<RunSummary, "trigger">>): string {
  const own = run.trigger === "schedule" && run.pipeline;
  return own || run.subject?.trim() || (run.pr === null ? `${STARTS[run.trigger ?? ""] ?? "Run of"} ${branchOf(run) ?? placeOf(run)}` : `Pull request #${run.pr}`);
}

/** What it is called within its repository: "#128", "main", or its commit. */
export const refOf = (run: Named & Pick<RunSummary, "sha">) => (run.pr !== null ? `#${run.pr}` : (branchOf(run) ?? shortSha(run.sha)));

/** "test, build and 3 more". */
export const listed = (names: string[]) => (names.length > 3 ? `${names.slice(0, 2).join(", ")} and ${names.length - 2} more` : names.join(", ").replace(/, ([^,]*)$/, " and $1"));

/** What became of the jobs of a run that did not pass: "in 1 of 4 jobs, 1 skipped". One that may fail is never among the failed or the passed. Empty when it had only one. */
export function tallyOf(jobs: Pick<Job, "state">[]): string {
  if (jobs.length < 2) return "";
  const count = (is: (state: string) => boolean) => jobs.filter(({ state }) => is(state)).length;
  const [failed, allowed, passed, skipped, canceled] = [count(isFailure), ...["allowed_failure", "passed", "skipped", "canceled"].map((is) => count((state) => state === is))] as [number, number, number, number, number];
  const first = failed || allowed ? ` in ${failed || allowed} of ${jobs.length} jobs` : passed ? ` after ${passed} of ${jobs.length} jobs had passed` : "";
  return [first, failed && allowed ? `${allowed} allowed to fail` : "", failed && canceled ? `${canceled} canceled` : "", failed && skipped ? `${skipped} skipped` : ""].filter(Boolean).join(", ");
}

const TRIGGERS: Record<string, string> = { push: "Push", pull_request: "Pull request", merge_group: "Merge queue", schedule: "Schedule", manual: "By hand", poll: "New commit" };
/** What started a run, in the middle of a line. */
export const eventName = (trigger: string) => TRIGGERS[trigger] ?? words(trigger).replace(/^./, (first) => first.toUpperCase());
/** The same within a sentence. */
export const eventWords = (trigger: string) => TRIGGERS[trigger]?.toLowerCase() ?? words(trigger);

export function triggerOf({ trigger, pr }: Pick<Run, "trigger" | "pr">): string | null {
  if (trigger === null) return null;
  return pr === null ? eventName(trigger) : `${eventName(trigger)} #${pr}`;
}

/** How long the last round of a run took. Null while it goes on, and when nothing of it was measured. */
export const tookOf = ({ finished_ms, queued_ms }: Pick<Run, "finished_ms" | "queued_ms">) => (finished_ms === null ? null : Math.max(0, finished_ms - queued_ms));

export const nameOf = ({ display_name, user_id }: Actor) => display_name ?? shortId(user_id);

/** How an attempt came about. Null of a first one, which the run itself started. */
export function causeOf({ started_by }: Pick<EarlierAttempt, "started_by">, number: number): string | null {
  if (started_by) return `run again by ${nameOf(started_by)}`;
  return number > 1 ? "ran again by itself after a fault" : null;
}
