import type { RunSummary } from "@/api/types.ts";
import { isFailure, isMoving } from "../../lib/states.ts";
import { refName } from "../../lib/format.ts";
import { logHref } from "../../lib/routes.ts";
import { reasonLine } from "../runs/failures.ts";

type Row = RunSummary;

/** Where the error of a failed run stands in its log. */
export const errorHref = ({ id, failure }: Pick<Row, "id" | "failure">) => (failure ? logHref(id, failure.attempt, failure.log_seq === null ? undefined : { seq: failure.log_seq }) : null);

/** `#482`, or the branch. */
export const refOf = ({ pr, ref }: Pick<Row, "pr" | "ref">) => (pr !== null ? `#${pr}` : ref ? refName(ref) : null);

export const isUnderWay = ({ state }: Pick<Row, "state">) => state === "active" || state === "pending";

/** It goes on only once somebody has approved a job of it. */
export const restsOnApproval = ({ waits_for_approval, jobs }: Pick<Row, "waits_for_approval" | "jobs">) => waits_for_approval && jobs !== undefined && !jobs.some(([, state]) => isMoving(state));

const listed = (names: string[]) => (names.length > 3 ? `${names.slice(0, 2).join(", ")} and ${names.length - 2} more` : names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : names[0]);

/** The line under the title of a run that did not simply pass or runs: why, as far as the controller knows. */
export function noteOf(run: Row, wait: string | undefined): string | null {
  const jobs = run.jobs ?? [];
  if (run.waits_for_approval) return "Waits for approval";
  if (run.state === "pending") return wait ?? null;
  if (run.state === "canceled") {
    const begun = jobs.filter(([, state, , start]) => state === "canceled" && start !== null).map(([name]) => name);
    return begun.length ? `Stopped in ${listed(begun)}` : jobs.some(([, , , start]) => start !== null) ? "Stopped between two jobs" : "Canceled before it began";
  }
  if (run.state === "allowed_failure") {
    const names = jobs.filter(([, state]) => state === "allowed_failure").map(([name]) => name);
    return reasonLine(run) ?? (names.length ? `${listed(names)} failed, which is allowed` : null);
  }
  if (!isFailure(run.state)) return null;
  const said = run.state === "infra_failed" && !run.failure?.message ? null : reasonLine(run);
  if (said) return said;
  const failed = jobs.filter(([, state]) => isFailure(state)).map(([name]) => name);
  if (run.state === "infra_failed") return failed.length ? `${listed(failed)}: the worker failed, not the change` : "The worker failed, not the change";
  return failed.length ? `${listed(failed)} failed` : null;
}
