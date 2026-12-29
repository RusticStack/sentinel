import type { Loaded } from "@/api/loaded.ts";
import type { RepositoriesSummary, Run, RunPage, RunSummary } from "@/api/types.ts";
import type { Queue } from "@/api/work.ts";
import type { RunsFilter } from "@/lib/routes.ts";
import { isStuck } from "../queue/stuck.ts";
import { isMatch, isNamed, isWithin, type Search, searchOf, statesOf } from "./query.ts";

type Read = <T>(path: string) => Promise<Loaded<T>>;

export interface Feed {
  runs: RunSummary[];
  next: string | null;
  /** The search went through this many runs in hand, because the controller cannot search for it. Null: through all. */
  among: number | null;
  /** By run, why a job of it does not start. */
  waits: Record<string, string>;
}

export const PAGE = 50;
/** For a search that can only look at what is in hand. */
const WIDE = 100;
/** Repositories of one name in several organizations. */
const NAMESAKES = 5;

/**
 * The runs that a filter means, for the page and for its updates in the browser. Several states are several reads with
 * one cursor, because a cursor is a moment and holds in every list. `narrow` is the organization of the scope.
 */
export async function readRuns(read: Read, filter: RunsFilter, narrow: string | null): Promise<Loaded<Feed>> {
  const { repository, pipeline, state, event, author, mine, q, after } = filter;
  const list = async (limit: number, branch = filter.branch): Promise<Loaded<RunPage>> => {
    const pages = await Promise.all(
      statesOf(state).map((each) => {
        const query = new URLSearchParams({ limit: String(limit), include: "jobs,failure" });
        for (const [name, value] of Object.entries({ after, repository, state: each, mine: mine && "1", branch, pipeline, event, author, tenant: repository ? null : narrow })) if (value) query.set(name, value);
        return read<RunPage>(`/api/v1/runs?${query}`);
      }),
    );
    return merged(pages, limit);
  };

  let page: Loaded<RunPage>;
  let among: number | null = null;
  const search = q ? searchOf(q) : null;
  if (search?.by === "run" || (search?.by === "number" && !mine)) {
    page = await named(read, search, filter, narrow);
  } else if (search?.by === "sha" && repository) {
    const [tenant = "", name = ""] = repository.split("/", 2);
    const query = new URLSearchParams({ limit: String(PAGE), include: "jobs,failure", sha: search.prefix, ...(after ? { after } : null) });
    page = await read<RunPage>(`/api/v1/tenants/${encodeURIComponent(tenant)}/repos/${encodeURIComponent(name)}/runs?${query}`);
    // The controller combines it with nothing else.
    if (page.ok) page = { ok: true, value: { ...page.value, runs: page.value.runs.filter((run) => isWithin(run, filter)) } };
  } else if (search) {
    // A branch is found by its whole name, among all runs.
    const branch = search.by === "text" && !mine && !filter.branch && !/\s/.test(search.text) ? await list(PAGE, search.text) : null;
    if (branch && (!branch.ok || branch.value.runs.length)) page = branch;
    else {
      page = await list(WIDE);
      if (page.ok) {
        among = page.value.runs.length;
        page = { ok: true, value: { runs: page.value.runs.filter((run) => isMatch(run, q!)), next: page.value.next } };
      }
    }
  } else page = await list(PAGE);
  if (!page.ok) return page;
  return { ok: true, value: { ...page.value, among, waits: await waitsOf(read, page.value.runs) } };
}

const NONE: RunPage = { runs: [], next: null };

/** The run that has the number, then those of the pull request that has it; or the run of an address. */
async function named(read: Read, search: Extract<Search, { by: "number" | "run" }>, filter: RunsFilter, narrow: string | null): Promise<Loaded<RunPage>> {
  // What is not there and what the reader may not see are one answer, and it is no fault of a search.
  const nothing = <T,>({ error }: Extract<Loaded<T>, { ok: false }>): Loaded<RunPage> => (error.status === 404 || error.status === 400 ? { ok: true, value: NONE } : { ok: false, error });
  let { repository } = filter;
  let number: number;
  if (search.by === "run") {
    const run = await read<Run>(`/api/v1/runs/${search.id}`);
    if (!run.ok) return nothing(run);
    const own = `${run.value.repository.tenant}/${run.value.repository.name}`;
    if (repository && repository !== own) return { ok: true, value: NONE };
    [repository, number] = [own, run.value.number];
  } else {
    number = search.number;
    if (!repository && search.repository) {
      const name = search.repository.split("/").at(-1)!;
      const known = await read<RepositoriesSummary>(`/api/v1/repositories/summary?${new URLSearchParams({ q: name, limit: "100", ...(narrow ? { tenant: narrow } : null) })}`);
      if (!known.ok) return known;
      const own = known.value.repositories.filter((each) => isNamed(each.repository, search.repository!)).slice(0, NAMESAKES);
      const pages = await Promise.all(own.map((each) => named(read, { by: "number", number }, { ...filter, repository: `${each.repository.tenant}/${each.repository.name}` }, narrow)));
      // Of several, only the newest of each: a cursor is of one list.
      const whole: Loaded<RunPage> = pages.length === 1 ? pages[0]! : merged(pages, PAGE);
      return whole;
    }
    if (repository && search.repository && !isNamed({ tenant: repository.split("/")[0]!, name: repository.split("/")[1]! }, search.repository)) return { ok: true, value: NONE };
  }
  const list = async (by: "number" | "pr"): Promise<Loaded<RunPage>> => {
    const query = new URLSearchParams({ limit: String(PAGE), include: "jobs,failure", [by]: String(number) });
    for (const [name, value] of Object.entries({ repository, tenant: repository ? null : narrow, after: by === "pr" ? filter.after : null })) if (value) query.set(name, value);
    const answer = await read<RunPage>(`/api/v1/runs?${query}`);
    return answer.ok ? answer : nothing(answer);
  };
  const [own, pulls] = await Promise.all([filter.after ? { ok: true as const, value: NONE } : list("number"), search.by === "run" ? { ok: true as const, value: NONE } : list("pr")]);
  if (!own.ok) return own;
  if (!pulls.ok) return pulls;
  const first = own.value.runs.filter((run) => search.by !== "run" || run.id === search.id);
  const rest = pulls.value.runs.filter(({ id }) => !first.some((run) => run.id === id));
  return { ok: true, value: { runs: [...first, ...rest].filter((run) => isWithin(run, filter)), next: pulls.value.next } };
}

function merged(pages: Loaded<RunPage>[], limit: number): Loaded<RunPage> {
  const broken = pages.find((page) => !page.ok);
  if (broken) return broken;
  const values = pages.flatMap((page) => (page.ok ? [page.value] : []));
  if (values.length === 1) return pages[0]!;
  const all = values.flatMap(({ runs }) => runs).sort((a, b) => b.created_ms - a.created_ms || (a.id < b.id ? 1 : -1));
  // Below the end of a list that goes on, its next runs are missing.
  const ends = values.filter(({ next }) => next).map(({ runs }) => runs.at(-1)!.created_ms);
  const whole = all.filter(({ created_ms }) => ends.every((end) => created_ms >= end)).slice(0, limit);
  const last = whole.at(-1);
  return { ok: true, value: { runs: whole, next: last && (ends.length || whole.length < all.length) ? `${last.created_ms}.${last.id}` : null } };
}

/** What the queue says about the runs that nothing works on. Asked only when there is one. */
async function waitsOf(read: Read, runs: RunSummary[]): Promise<Record<string, string>> {
  const waiting = runs.filter(({ state }) => state === "pending");
  const tenants = [...new Set(waiting.map(({ repository }) => repository.tenant))].slice(0, 8);
  const queues = await Promise.all(tenants.map((slug) => read<Queue>(`/api/v1/queue?tenant=${encodeURIComponent(slug)}&limit=100`)));
  const waits: Record<string, string> = {};
  const known = new Set(waiting.map(({ id }) => id));
  for (const queue of queues) {
    for (const { run, name, reason } of queue.ok ? queue.value.jobs : []) {
      // One that waiting will not end counts more than one that waits its turn.
      if (known.has(run) && (isStuck(reason.code) || !waits[run])) waits[run] = `${name}: ${reason.text}`;
    }
  }
  return waits;
}
