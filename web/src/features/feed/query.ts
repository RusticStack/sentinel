import type { Place, RunState, RunSummary } from "@/api/types.ts";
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

/** `number`: of a run or a pull request, since both are called so. `repository`: its name, with or without its organization. */
export type Search = { by: "number"; number: number; repository?: string } | { by: "run"; id: string } | { by: "sha"; prefix: string } | { by: "text"; text: string };

const NUMBER = /^(?:([\w.-]+(?:\/[\w.-]+)?) ?)?#([1-9]\d{0,9})$/;
/** An ID alone, or any address of the run, also of one of its jobs. */
const RUN = /^(?:https?:\/\/\S+?\/runs\/)?(run_[\w-]{36})(?:[/?#]\S*)?$/;

export function searchOf(q: string): Search {
  const [, repository, number] = q.match(NUMBER) ?? [];
  if (number) return { by: "number", number: Number(number), ...(repository ? { repository } : null) };
  const run = q.match(RUN)?.[1];
  if (run) return { by: "run", id: run };
  return /^[0-9a-f]{7,64}$/i.test(q) ? { by: "sha", prefix: q.toLowerCase() } : { by: "text", text: q };
}

/** `app` and `acme/app` are both names of it. */
export const isNamed = ({ tenant, name }: Place, said: string) => [name, `${tenant}/${name}`].some((each) => each.toLowerCase() === said.toLowerCase());

/** What a number found, the run that has it first. Null for a search that is not one of a number. */
export function byNumber(runs: RunSummary[], q: string | undefined): { title: string; runs: RunSummary[] }[] | null {
  const search = q ? searchOf(q) : null;
  if (search?.by !== "number") return null;
  const own = runs.filter(({ number }) => number === search.number);
  return [
    { title: `Run #${search.number}`, runs: own },
    { title: `Pull request #${search.number}`, runs: runs.filter((run) => !own.includes(run)) },
  ].filter((group) => group.runs.length);
}

/** Whether a run in hand is one that `q` means: by its number or commit, or by every word in what it is called. */
export function isMatch({ id, number, pr, sha, subject, author, ref, head_ref, repository, pipeline }: RunSummary, q: string): boolean {
  const search = searchOf(q);
  if (search.by === "number") return (number === search.number || pr === search.number) && (!search.repository || isNamed(repository, search.repository));
  if (search.by === "run") return id === search.id;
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
