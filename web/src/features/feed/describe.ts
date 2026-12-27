import type { RunSummary } from "@/api/types.ts";
import { isFailure } from "../../lib/states.ts";
import { duration, refName } from "../../lib/format.ts";
import { logHref } from "../../lib/routes.ts";
import { reasonLine } from "../runs/failures.ts";

type Row = RunSummary;

/** What the change calls itself. A commit is never a title: nobody knows it by that. */
export const titleOf = ({ subject, pipeline, ref, repository }: Pick<Row, "subject" | "pipeline" | "ref" | "repository">) => subject?.trim() || `Run of ${pipeline ?? (ref ? refName(ref) : repository.name)}`;

/** Where the error of a failed run stands in its log. */
export const errorHref = ({ id, failure }: Pick<Row, "id" | "failure">) => (failure ? logHref(id, failure.attempt, failure.log_seq === null ? undefined : { seq: failure.log_seq }) : null);

/** `#482`, or the branch. */
export const refOf = ({ pr, ref }: Pick<Row, "pr" | "ref">) => (pr !== null ? `#${pr}` : ref ? refName(ref) : null);

export const isUnderWay = ({ state }: Pick<Row, "state">) => state === "active" || state === "pending";

/** How long the run took. Null while it goes on, and when nobody measured it. */
export const tookOf = ({ finished_ms, queued_ms }: Pick<Row, "finished_ms" | "queued_ms">) => (finished_ms === null ? null : Math.max(0, finished_ms - queued_ms));

/** How much longer than usual, from a tenth and ten seconds on: less is how machines are. */
export function overBy(ms: number | null, usual: number | null): number | null {
  if (ms === null || usual === null) return null;
  const over = ms - usual;
  return over >= 10_000 && over >= usual / 10 ? over : null;
}

const listed = (names: string[]) => (names.length > 3 ? `${names.slice(0, 2).join(", ")} and ${names.length - 2} more` : names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : names[0]);

/** The line under the title of a run that did not simply pass or runs: why, as far as the controller knows. */
export function noteOf(run: Row, wait: string | undefined): string | null {
  const jobs = run.jobs ?? [];
  if (run.state === "pending") return wait ?? null;
  if (run.state === "canceled") {
    const begun = jobs.filter(([, state, , start]) => state === "canceled" && start !== null).map(([name]) => name);
    return begun.length ? `Stopped in ${listed(begun)}` : jobs.some(([, , , start]) => start !== null) ? "Stopped between two jobs" : "Canceled before it began";
  }
  if (!isFailure(run.state)) return null;
  const said = run.state === "infra_failed" && !run.failure?.message ? null : reasonLine(run);
  if (said) return said;
  const failed = jobs.filter(([, state]) => isFailure(state)).map(([name]) => name);
  if (run.state === "infra_failed") return failed.length ? `${listed(failed)}: the worker failed, not the change` : "The worker failed, not the change";
  return failed.length ? `${listed(failed)} failed` : null;
}

/** "3:24, 34 s longer than usual" in words, for the title of the time. */
export function comparedOf(ms: number | null, usual: number | null): string | undefined {
  if (ms === null || usual === null) return undefined;
  const over = overBy(ms, usual);
  const under = overBy(usual, ms);
  return over ? `${duration(over)} longer than usual` : under ? `${duration(under)} shorter than usual` : "As long as usual";
}

/** The end of a path, whose beginning says least: `…/handlers/delivery.test.ts`. */
export function endOfPath(path: string, most: number): string {
  if (path.length <= most) return path;
  const parts = path.split("/");
  let end = parts.pop()!;
  while (parts.length && end.length + parts.at(-1)!.length + 3 <= most) end = `${parts.pop()}/${end}`;
  return `…/${end}`;
}

const DAY = 86_400_000;
const WEEKDAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

/** The runs under the headings of a list: what goes on, then day by day. `zone`: minutes that the reader's clock is behind UTC. */
export function byDay<T extends Row>(runs: T[], now: number, zone: number): { label: string; runs: T[] }[] {
  const dayOf = (ms: number) => Math.floor((ms - zone * 60_000) / DAY);
  const today = dayOf(now);
  const groups = new Map<string, T[]>();
  const live = runs.filter(isUnderWay);
  if (live.length) groups.set("Now", live);
  for (const run of runs) {
    if (isUnderWay(run)) continue;
    const day = dayOf(run.created_ms);
    const back = today - day;
    const date = new Date(day * DAY);
    const label =
      back <= 0 ? (live.length ? "Earlier today" : "Today") : back === 1 ? "Yesterday" : `${WEEKDAYS[date.getUTCDay()]}, ${date.getUTCDate()} ${MONTHS[date.getUTCMonth()]}${back > 300 ? ` ${date.getUTCFullYear()}` : ""}`;
    const group = groups.get(label);
    if (group) group.push(run);
    else groups.set(label, [run]);
  }
  return [...groups].map(([label, runs]) => ({ label, runs }));
}
