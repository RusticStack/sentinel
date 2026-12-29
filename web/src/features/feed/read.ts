import type { Loaded } from "@/api/loaded.ts";
import type { RunPage, RunSummary } from "@/api/types.ts";
import type { Queue } from "@/api/work.ts";
import type { RunsFilter } from "@/lib/routes.ts";
import { isStuck } from "../queue/stuck.ts";
import { isMatch, isWithin, searchOf, statesOf } from "./query.ts";

export type Read = <T>(path: string) => Promise<Loaded<T>>;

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
    // Fetched when somebody looks for one: every list of runs would carry it otherwise.
    page = await (await import("./named.ts")).readNamed(read, search, filter, narrow);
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

export function merged(pages: Loaded<RunPage>[], limit: number): Loaded<RunPage> {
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
