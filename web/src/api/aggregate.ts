/** The JSON of the aggregates (`src/app/aggregate`, written in Go). Each part carries its own failure. */
import type { Loaded } from "./loaded.ts";
import type { Artifacts, AttemptCaches, AttemptId, AttemptSteps, JobId, Pipeline, RepositoriesSummary, RunHistogram, RunId, RunPage } from "./types.ts";
import type { FlakyTests, Queue, Workers } from "./work.ts";

interface OfAttempt<T> {
  job: JobId;
  name: string;
  attempt: AttemptId;
  part: Loaded<T>;
}

export interface RunDetails {
  pipeline: Loaded<Pipeline>;
  artifacts: Loaded<Artifacts>;
  /** Of the first jobs that failed, timed out or could not run. */
  steps: OfAttempt<AttemptSteps>[];
  /** Of the first jobs that have settled. */
  caches: OfAttempt<AttemptCaches>[];
  /** Of the same pull request or branch, or else of the repository, this one among them. */
  recent: Loaded<RunPage>;
  /** The newest that passed on the branch of a run that failed. Those of pull requests into it are among them. */
  passed: Loaded<RunPage> | null;
  /** When a failed test has a name. */
  flaky: Loaded<FlakyTests> | null;
}

export const runDetailsPath = (id: RunId) => `/aggregate/run/${id}`;

type OfOrganization<T> = { organization: string } & Loaded<T>;

/** What an administrator of an organization has to put right. */
export interface Care {
  storage: "ok" | "soft" | "hard";
  used_bytes: number;
  quota_bytes: number;
  /** Checks that GitHub did not take in the last day. */
  refused: number;
}

/** The workers that the reader's jobs may use, or for a platform administrator all of them. Cores are those of the ones that can run jobs. */
export interface WorkersCount {
  workers: number;
  offline: number;
  /** Connected, and unable to run a job. Zero for whoever is not told. */
  unfit: number;
  busy_millis: number;
  all_millis: number;
}

/** The parts of a page about work. Only those that were asked for are there. */
export interface Work {
  active?: Loaded<RunPage>;
  pending?: Loaded<RunPage>;
  /** One list for each way to fail. */
  failed?: Loaded<RunPage>[];
  mine?: Loaded<RunPage>;
  day?: Loaded<RunHistogram>;
  repositories?: Loaded<RepositoriesSummary>;
  queue?: OfOrganization<Queue>[];
  workers?: OfOrganization<Workers>[];
  /** Comes with the workers. */
  capacity?: Loaded<WorkersCount>;
  care?: OfOrganization<Care>[];
  hosts?: Loaded<{ outdated: number }>;
}

/** `one`: the organization of several that the page is about. `slugs`: all that it is about. `admin`: those the reader looks after. */
export interface About {
  one: string | null;
  slugs: string[];
  admin?: string[];
  /** The reader administers the platform: what the workers do is counted over all of them. */
  platform?: boolean;
}

export function workPath(of: readonly (keyof Work)[], { one, slugs, admin = [], platform }: About): string {
  const query = new URLSearchParams({ of: of.join(",") });
  if (one) query.set("tenant", one);
  if (platform) query.set("platform", "1");
  for (const slug of slugs) query.append("org", slug);
  for (const slug of admin) query.append("admin", slug);
  return `/aggregate/work?${query}`;
}

/** `parts` over `old`. A part that could not be read again leaves what is known of it. */
export function newerWork(old: Work, parts: Work): Work {
  const isWhole = (part: Work[keyof Work]) => (Array.isArray(part) ? part.every(({ ok }) => ok) : part?.ok);
  return { ...old, ...Object.fromEntries(Object.entries(parts).filter(([name, part]) => isWhole(part) || !isWhole(old[name as keyof Work]))) };
}

/** What went wrong in a read of several parts, or null. */
export const faultIn = (parts: Work) => Object.values(parts).flat().find((part) => !part.ok)?.error ?? null;
