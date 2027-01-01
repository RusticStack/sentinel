/** The JSON of the aggregates (`src/app/aggregate`, written in Go). Each part carries its own failure. */
import type { LogStep } from "../features/logs/document.ts";
import type { Given, Spot } from "../features/logs/store.ts";
import type { Loaded } from "./loaded.ts";
import type { Approvals, Artifacts, AttemptCaches, AttemptId, AttemptSteps, JobId, LogGone, LogOutline, Pipeline, RepositoriesSummary, RunHistogram, RunId, RunPage, RunSnapshot, Summaries } from "./types.ts";
import type { FlakyTests, Queue, Workers } from "./work.ts";

interface OfAttempt<T> {
  job: JobId;
  name: string;
  attempt: AttemptId;
  part: Loaded<T>;
}

/** An error or a warning that was recognised, and the frame it stands in. */
export interface Finding {
  severity: "error" | "warning";
  message: string;
  /** Where in the repository. */
  place?: string;
  seq: number;
}

/** One job with the beginning of what is read of its log. */
export interface Opened {
  job: JobId;
  /** Null while no worker has taken the job. */
  attempt: AttemptId | null;
  /** The job has run again since. */
  earlier: boolean;
  steps: LogStep[];
  points: LogOutline["points"];
  complete: boolean;
  /** The log was deleted. */
  expired: LogGone | null;
  /** The services that had ended by themselves before the last step was over. */
  services_ended: string[];
  /** How `finalize` went wrong; empty when it did not. */
  finalizer: string;
  given: Given | null;
  /** The steps that are open at first. */
  open: number[];
  /** The line that was asked for. */
  asked: Spot | null;
  /** The line that states the error. */
  error: Spot | null;
  /** Where the log opens. Without a line that is its end while it is written, and else its beginning. */
  goal: Spot | null;
  findings: Finding[];
}

/** What the run page opens with. */
export interface RunOpening {
  snapshot: RunSnapshot;
  pipeline: Loaded<Pipeline>;
  /** Null: the page is about the run as a whole. */
  opened: Opened | null;
}

/** `summary` opens no job, and `job` leaves out what the page has already. Without a job or an attempt one is chosen. */
export function openingPath(run: RunId, query: { view?: "summary" | "job"; job?: string; attempt?: string; seq?: string; row?: string }): string {
  const given = Object.entries(query).filter((entry): entry is [string, string] => Boolean(entry[1]));
  return `/aggregate/run/${run}${given.length ? `?${new URLSearchParams(given)}` : ""}`;
}

/** What the summary of a run shows beside the run and its plan. */
export interface RunDetails {
  artifacts: Loaded<Artifacts>;
  summaries: Loaded<Summaries>;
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

export const runDetailsPath = (id: RunId) => `/aggregate/run/${id}/summary`;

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
  /** What waits for an answer of the reader. */
  approvals?: Loaded<Approvals>;
  day?: Loaded<RunHistogram>;
  repositories?: Loaded<RepositoriesSummary>;
  queue?: OfOrganization<Queue>[];
  workers?: OfOrganization<Workers>[];
  /** Comes with the workers. */
  capacity?: Loaded<WorkersCount>;
  care?: OfOrganization<Care>[];
  hosts?: Loaded<{ outdated: number }>;
  /** A release to tell of, and one that did not come up. Either is empty when there is none. `able`: the page installs it. */
  updates?: Loaded<{ newer: string; able: boolean; failed: string }>;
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
