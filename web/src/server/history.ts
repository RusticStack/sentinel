import "server-only";
import { redirect } from "next/navigation";
import type { Route } from "next";
import type { Loaded } from "@/api/loaded";
import type { RepositoriesSummary, RunPage } from "@/api/types";
import { repositoryOf } from "@/features/history/query";
import { read, required } from "./controller";
import { repositoriesOf } from "./organizations";
import { scope } from "./scope";

export type Raw = Record<string, string | string[] | undefined>;
export interface Where {
  repo: string;
  tenant: string;
  name: string;
}

/** The repositories of the organizations that the reader chose, as the controller sums them up. */
export async function summaryOf(limit: number): Promise<Loaded<RepositoriesSummary>> {
  const { narrow } = await scope();
  return required(await read<RepositoriesSummary>(`/api/v1/repositories/summary?${new URLSearchParams({ limit: String(limit), ...(narrow ? { tenant: narrow } : null) })}`));
}

/** Rows of the list of all repositories that are read at once. */
export const ROWS = 50;
/** The most that the controller gives in one answer. */
const ANSWER = 100;

/** Those whose default branch fails first. `show` of them, in as many reads as that takes. */
export async function standingsOf({ org, q, show }: { org: string | null; q: string; show: number }): Promise<Loaded<RepositoriesSummary>> {
  const { narrow } = await scope();
  const tenant = org ?? narrow;
  const rows: RepositoriesSummary["repositories"] = [];
  let after: string | null = null;
  for (;;) {
    const query = new URLSearchParams({ order: "standing", limit: String(Math.min(ANSWER, show - rows.length)), ...(tenant ? { tenant } : null), ...(q ? { q } : null), ...(after ? { after } : null) });
    const page: Loaded<RepositoriesSummary> = await required(await read<RepositoriesSummary>(`/api/v1/repositories/summary?${query}`));
    if (!page.ok) return page;
    rows.push(...page.value.repositories);
    after = page.value.next;
    if (!after || rows.length >= show) return { ok: true, value: { ...page.value, repositories: rows } };
  }
}

/** The repository of the address, or else the one that ran last: nobody has to choose before there is anything to see. Null when there is none. */
export async function chosenRepository(raw: Raw, hrefOf: (query: Record<string, string>) => Route): Promise<Where | null> {
  const where = repositoryOf(raw);
  if (where) return where;
  const newest = await summaryOf(1);
  const first = newest.ok ? newest.value.repositories[0]?.repository : undefined;
  if (first) redirect(hrefOf({ repo: `${first.tenant}/${first.name}` }));
  return null;
}

/** The names to choose from: those of the chosen organizations. */
export async function repositoryNames(): Promise<string[]> {
  const { chosen } = await scope();
  const lists = await Promise.all(chosen.map(async (slug) => (await repositoriesOf(slug)).repositories.map(({ name }) => `${slug}/${name}`)));
  return lists.flat();
}

/** The newest runs with their jobs, the oldest first, as everything here is counted. */
export async function runsOf({ repo }: Where, limit: string, failure = false): Promise<Loaded<RunPage["runs"]>> {
  const page = await required(await read<RunPage>(`/api/v1/runs?${new URLSearchParams({ repository: repo, include: failure ? "jobs,failure" : "jobs", limit })}`));
  return page.ok ? { ok: true, value: page.value.runs.toReversed() } : page;
}
