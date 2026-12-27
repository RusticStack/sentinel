import type { Run, RunSummary } from "@/api/types.ts";
import { refName, words } from "../../lib/format.ts";

type Named = Pick<RunSummary, "subject" | "pipeline" | "ref" | "head_ref" | "pr" | "repository">;

export const placeOf = ({ repository }: Pick<Named, "repository">) => `${repository.tenant}/${repository.name}`;
/** The branch the change is on. */
export const branchOf = ({ head_ref, ref, pr }: Pick<Named, "head_ref" | "ref" | "pr">) => head_ref ?? (pr === null && ref !== null ? refName(ref) : null);

/** What the change calls itself; a run without one is a run of something, and never only a commit. */
export const titleOf = (run: Named) => run.subject?.trim() || `Run of ${run.pipeline ?? branchOf(run) ?? placeOf(run)}`;

/** Where it belongs: "acme/app #128", "acme/app main". */
export function whereOf(run: Named): string {
  const of = run.pr !== null ? `#${run.pr}` : branchOf(run);
  return of === null ? placeOf(run) : `${placeOf(run)} ${of}`;
}

const TRIGGERS: Record<string, string> = { push: "Push", pull_request: "Pull request", schedule: "Schedule", manual: "By hand", poll: "New commit" };
export function triggerOf({ trigger, pr }: Pick<Run, "trigger" | "pr">): string | null {
  if (trigger === null) return null;
  const said = words(trigger);
  const name = TRIGGERS[trigger] ?? said.charAt(0).toUpperCase() + said.slice(1);
  return pr === null ? name : `${name} #${pr}`;
}

/** How long the last round of a run took. Null while it goes on, and when nothing of it was measured. */
export const tookOf = ({ finished_ms, queued_ms }: Pick<Run, "finished_ms" | "queued_ms">) => (finished_ms === null ? null : Math.max(0, finished_ms - queued_ms));
