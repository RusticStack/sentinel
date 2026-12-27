import type { Loaded } from "@/api/loaded";
import type { RepositoriesSummary, RunPage } from "@/api/types";
import type { Queue, Workers } from "@/api/work";
import { reasonOf } from "@/features/queue/reasons";

/** What the sidebar says about the reader's work. Null: it could not be read, or is not known, and is left out. */
export interface Standing {
  running: { count: number; more: boolean } | null;
  /** Jobs that waiting will not start. */
  stuck: number | null;
  offline: number | null;
  /** Of the connected workers. */
  cores: { busy: number; all: number } | null;
  repositories: { name: string; full: string; branch: string | null; state: string | null; usual_ms: number | null }[];
  /** There are repositories beside these. */
  more: boolean;
}

export interface Chosen {
  one: string | null;
  slugs: string[];
}

export const EMPTY: Standing = { running: null, stuck: null, offline: null, cores: null, repositories: [], more: false };
const SHOWN = 8;
/** Every organization has a queue and workers of its own to ask for. With more than this the sidebar goes without. */
const MOST = 8;

/** Only the runs and repositories of one organization, when the reader chose one of several. */
export const inScope = (path: string, one: string | null) => (one ? `${path}${path.includes("?") ? "&" : "?"}tenant=${encodeURIComponent(one)}` : path);

/** `read` is the server's or the browser's: both ask the controller the same. */
export async function standing(read: <T>(path: string) => Promise<Loaded<T>>, { one, slugs }: Chosen): Promise<Standing> {
  const each = slugs.length <= MOST ? slugs.map(encodeURIComponent) : [];
  const [runs, summary, queues, workers] = await Promise.all([
    read<RunPage>(inScope("/api/v1/runs?state=active&limit=100", one)),
    read<RepositoriesSummary>(inScope(`/api/v1/repositories/summary?limit=${SHOWN}`, one)),
    Promise.all(each.map((slug) => read<Queue>(`/api/v1/queue?tenant=${slug}&limit=100`))),
    Promise.all(each.map((slug) => read<Workers>(`/api/v1/workers?tenant=${slug}`))),
  ]);
  const repositories = summary.ok ? summary.value.repositories : [];
  const names = repositories.map(({ repository }) => repository.name);
  // A worker of a shared pool is in the answer of every organization that may use it.
  const machines = new Map(workers.flatMap((answer) => (answer.ok ? answer.value.pools.flatMap((pool) => pool.workers) : [])).map((worker) => [worker.id, worker]));
  const connected = [...machines.values()].filter((worker) => worker.connected);
  const all = connected.reduce((sum, { capacity }) => sum + (capacity?.cpu_millis ?? 0), 0);
  return {
    running: runs.ok ? { count: runs.value.runs.length, more: runs.value.next !== null } : null,
    stuck: queues.length && queues.every(({ ok }) => ok) ? queues.reduce((sum, queue) => sum + (queue.ok ? queue.value.jobs.filter(({ reason }) => reasonOf(reason).stuck).length : 0), 0) : null,
    offline: workers.length && workers.every(({ ok }) => ok) ? machines.size - connected.length : null,
    cores: all ? { busy: Math.round(connected.reduce((sum, { held }) => sum + held.cpu_millis, 0) / 1000), all: Math.round(all / 1000) } : null,
    repositories: repositories.map(({ repository: { tenant, name }, branch, state, usual_ms }) => ({
      // The organization only where two of them have a repository of this name.
      name: names.filter((other) => other === name).length > 1 ? `${tenant}/${name}` : name,
      full: `${tenant}/${name}`,
      branch,
      state,
      usual_ms,
    })),
    more: summary.ok && summary.value.total > repositories.length,
  };
}
