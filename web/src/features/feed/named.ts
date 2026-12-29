import type { Loaded } from "@/api/loaded.ts";
import type { RepositoriesSummary, Run, RunPage } from "@/api/types.ts";
import type { RunsFilter } from "@/lib/routes.ts";
import { isNamed, isWithin, type Search } from "./query.ts";
import { merged, PAGE, type Read } from "./read.ts";

/** Repositories of one name in several organizations. */
const NAMESAKES = 5;

const found = (runs: RunPage["runs"], next: string | null = null): Loaded<RunPage> => ({ ok: true, value: { runs, next } });

/** The run that has the number, then those of the pull request that has it; or the run of an address. */
export async function readNamed(read: Read, search: Extract<Search, { by: "number" | "run" }>, filter: RunsFilter, narrow: string | null): Promise<Loaded<RunPage>> {
  const { after } = filter;
  const list = async (by: "number" | "pr", number: number, repository = filter.repository): Promise<Loaded<RunPage>> => {
    const query = new URLSearchParams({ limit: String(PAGE), include: "jobs,failure", [by]: String(number) });
    for (const [name, value] of Object.entries({ repository, tenant: repository ? null : narrow, after: by === "pr" ? after : null })) if (value) query.set(name, value);
    return read<RunPage>(`/api/v1/runs?${query}`);
  };

  if (search.by === "run") {
    const run = await read<Run>(`/api/v1/runs/${encodeURIComponent(search.id)}`);
    // One that is not there and one that the reader may not see are the same answer, and neither is a fault.
    if (!run.ok) return run.error.status === 404 || run.error.status === 400 ? found([]) : run;
    const { repository, number } = run.value;
    const own = `${repository.tenant}/${repository.name}`;
    if (filter.repository && filter.repository !== own) return found([]);
    const page = await list("number", number, own);
    return page.ok ? found(page.value.runs.filter((each) => each.id === search.id && isWithin(each, filter))) : page;
  }

  const both = async (repository?: string): Promise<Loaded<RunPage>> => {
    const [own, pulls] = await Promise.all([after ? found([]) : list("number", search.number, repository), list("pr", search.number, repository)]);
    if (!own.ok) return own;
    if (!pulls.ok) return pulls;
    const rest = pulls.value.runs.filter(({ id }) => !own.value.runs.some((run) => run.id === id));
    return found([...own.value.runs, ...rest].filter((run) => isWithin(run, filter)), pulls.value.next);
  };
  if (!search.repository) return both();
  if (filter.repository) {
    const [tenant = "", name = ""] = filter.repository.split("/", 2);
    return isNamed({ tenant, name }, search.repository) ? both() : found([]);
  }
  const query = new URLSearchParams({ q: search.repository.split("/").at(-1)!, limit: "100", ...(narrow ? { tenant: narrow } : null) });
  const known = await read<RepositoriesSummary>(`/api/v1/repositories/summary?${query}`);
  if (!known.ok) return known;
  const named = known.value.repositories.map(({ repository }) => repository).filter((each) => isNamed(each, search.repository!));
  return merged(await Promise.all(named.slice(0, NAMESAKES).map(({ tenant, name }) => both(`${tenant}/${name}`))), PAGE);
}
