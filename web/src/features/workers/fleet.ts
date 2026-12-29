import type { Hosts, Pools } from "@/api/administration.ts";
import type { Work, WorkersCount } from "@/api/aggregate.ts";
import type { Fault, Loaded } from "@/api/loaded.ts";
import type { WorkerJobs } from "@/api/work.ts";
import { waitingOf } from "../queue/waiting.ts";
import { placeOf, refOf, titleOf } from "../runs/names.ts";
import { byNeed, type Machine, merge } from "./machines.ts";
import { type Past, pacesOf, pastOf } from "./past.ts";

/** A job that no worker can run as things are. */
export interface Stuck {
  run: string;
  job: string;
  title: string;
  /** "acme/app #97", where the run is known. */
  place: string | null;
  text: string;
  since_ms: number;
}

/** What the pages about workers show, worked out of what was read. */
export interface Fleet {
  machines: Machine[];
  /** Counted where the sidebar's is. Null when it could not be. */
  count: WorkersCount | null;
  stuck: Stuck[];
  /** What could not be read: without it workers may be missing here. */
  failed: { what: string; fault: Fault }[];
  /** Pools of the reader that have no worker. */
  empty: string[];
  /** What brings an outdated machine up to date, run on it. */
  upgrade: string | null;
}

export const FLEET_PARTS = ["workers", "queue", "pending", "active"] as const;
const NOWHERE = ["no_worker", "no_matching_worker", "disk_short", "worker_offline", "arch_mismatch", "label_missing", "runtime_missing"];

/** `hosts` and `pools` are read for platform administrators only. */
export function fleetOf(work: Work, hosts: Loaded<Hosts> | null, pools: Loaded<Pools> | null, at: number): Fleet {
  const workers = work.workers ?? [];
  const lists = workers.flatMap((answer) => (answer.ok ? [answer.value] : []));
  const failed = workers.flatMap((answer) => (answer.ok ? [] : [{ what: `the workers of ${answer.organization}`, fault: answer.error }]));
  if (hosts && !hosts.ok) failed.push({ what: "the platform's record of its workers", fault: hosts.error });
  const machines = merge(lists, hosts?.ok ? hosts.value : null, pools?.ok ? pools.value : null).sort(byNeed);
  const used = new Set(machines.map(({ pool }) => pool));
  const named = [...lists.flatMap((list) => list.pools), ...(pools?.ok ? pools.value.pools : [])].map(({ name }) => name);
  return {
    machines,
    count: work.capacity?.ok ? work.capacity.value : null,
    failed,
    upgrade: hosts?.ok ? hosts.value.upgrade_command : null,
    empty: [...new Set(named)].filter((name) => !used.has(name)).sort(),
    stuck: waitingOf(work).flatMap(({ run, known, jobs }) =>
      jobs
        .filter(({ reason }) => NOWHERE.includes(reason.code))
        .map(({ name, reason: { text }, age_ms }) => ({ run, job: name, title: known ? titleOf(known) : name, place: known ? `${placeOf(known)} ${refOf(known)}` : null, text, since_ms: at - age_ms })),
    ),
  };
}

/** A fleet read again. What could not be read this time stays as it was. */
export function newerFleet(old: Fleet, next: Fleet): Fleet {
  if (!next.failed.length) return next;
  const seen = new Set(next.machines.map(({ id }) => id));
  return { ...next, machines: [...next.machines, ...old.machines.filter(({ id }) => !seen.has(id))].sort(byNeed), count: next.count ?? old.count, upgrade: next.upgrade ?? old.upgrade };
}

/** What workers ran, by their ids. */
export interface Ran {
  past: Record<string, Past>;
  /** The jobs themselves, where there is room to draw them. */
  jobs: Record<string, WorkerJobs>;
  paces: Record<string, number>;
}

/** The answer of `/aggregate/workers`. */
export interface RanAnswer {
  workers: ({ worker: string } & Loaded<WorkerJobs>)[];
}
export const ranPath = (ids: string[]) => `/aggregate/workers?${new URLSearchParams(ids.map((id) => ["of", id]))}`;
/** As many as the aggregate reads at once. */
export const MOST_READ = 64;
/** With at most so many machines every one shows its cores. */
export const FEW = 4;

/** `slugs`: the organizations the page is about. The answers have the jobs of all of the reader's. Null leaves every job. */
export function ranOf({ workers }: RanAnswer, full: boolean, slugs: string[] | null): Ran {
  const kept = (value: WorkerJobs) => (slugs ? { ...value, jobs: value.jobs.filter(({ repository }) => slugs.includes(repository.tenant)) } : value);
  const read = workers.flatMap((answer) => (answer.ok ? [[answer.worker, kept(answer.value)] as const] : []));
  return {
    past: Object.fromEntries(read.map(([id, value]) => [id, pastOf(value)])),
    jobs: full ? Object.fromEntries(read) : {},
    paces: Object.fromEntries(pacesOf(read.map(([worker, { jobs }]) => ({ worker, jobs })))),
  };
}

/** Whether a machine loses jobs, or takes much longer for them than the others do. In words, or null. */
export function troubleOf(id: string, { past, paces }: Ran): string | null {
  const { ended = 0, broken = 0 } = past[id] ?? {};
  const pace = paces[id];
  if (broken > 1 && broken * 3 >= ended) return `${broken} of its last ${ended} jobs broke off through no fault of their own.`;
  return pace ? `Its jobs took ${pace} times as long as the same jobs on other workers.` : null;
}
