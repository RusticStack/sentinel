import type { RunState, RunSummary } from "@/api/types.ts";
import type { RunsFilter } from "@/lib/routes.ts";
import { refName } from "../../lib/format.ts";
import { eventWords } from "../runs/names.ts";

const STATES: RunState[] = ["pending", "active", "passed", "allowed_failure", "failed", "infra_failed", "timed_out", "canceled", "skipped"];
const REPOSITORY = /^[A-Za-z0-9._-]{1,100}\/[A-Za-z0-9._-]{1,128}$/;
/** The controller's own mark for a place in the list, which it judges itself. */
const CURSOR = /^[\w.-]{1,200}$/;
const EVENT = /^[a-z_]{1,32}$/;

/** The filter from the address. What makes no sense is dropped. */
export function parseRunsFilter(raw: Record<string, string | string[] | undefined>): RunsFilter {
  const one = (name: string, shape: RegExp) => {
    const value = raw[name];
    return typeof value === "string" && shape.test(value.trim()) ? value.trim() : undefined;
  };
  const state = one("state", /./);
  return {
    repository: one("repository", REPOSITORY),
    branch: one("branch", /./)?.slice(0, 255),
    pipeline: one("pipeline", /./)?.slice(0, 64),
    event: one("event", EVENT),
    author: one("author", /./)?.slice(0, 200),
    state: STATES.find((each) => each === state),
    mine: one("mine", /^1$/) !== undefined,
    q: one("q", /./)?.slice(0, 200),
    after: one("after", CURSOR),
  };
}

/** The states behind a word of the toolbar: a run that timed out has failed, one that waits is under way. */
export const statesOf = (state: string | undefined): (string | undefined)[] => (state === "failed" ? ["failed", "timed_out", "infra_failed"] : state === "active" ? ["active", "pending"] : [state]);

/** Whether a run is within the parts of a filter that the controller leaves out when it looks for a number or a commit. */
export const isWithin = (run: RunSummary, { branch, pipeline, state, event, author }: RunsFilter) =>
  (!state || statesOf(state).includes(run.state)) && (!branch || (run.ref !== null && refName(run.ref) === branch)) && (!pipeline || run.pipeline === pipeline) && (!event || run.trigger === event) && (!author || run.author === author);

export type Search = { by: "pr"; number: number } | { by: "sha"; prefix: string } | { by: "text"; text: string };

export function searchOf(q: string): Search {
  const number = q.match(/^#([1-9]\d{0,9})$/)?.[1];
  if (number) return { by: "pr", number: Number(number) };
  return /^[0-9a-f]{7,64}$/i.test(q) ? { by: "sha", prefix: q.toLowerCase() } : { by: "text", text: q };
}

/** Whether a run in hand is one that `q` means: by its number or commit, or by every word in what it is called. */
export function isMatch({ pr, sha, subject, author, ref, head_ref, repository, pipeline }: RunSummary, q: string): boolean {
  const search = searchOf(q);
  if (search.by === "pr") return pr === search.number;
  if (search.by === "sha" && sha.startsWith(search.prefix)) return true;
  const text = [subject, author, ref && refName(ref), head_ref, `${repository.tenant}/${repository.name}`, pipeline, pr && `#${pr}`].filter(Boolean).join(" ").toLowerCase();
  return q
    .toLowerCase()
    .split(/\s+/)
    .every((word) => text.includes(word));
}

/** What a filter is called where it found nothing: "failed, acme/app, “retry”". */
export function namesOf({ repository, branch, pipeline, state, event, author, mine, q }: RunsFilter): string[] {
  return [mine && "mine", state && state.replaceAll("_", " "), repository, branch, pipeline && `the pipeline ${pipeline}`, event && eventWords(event), author && `by ${author}`, q && `“${q}”`].filter((name): name is string => Boolean(name));
}
