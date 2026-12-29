/** Every address the interface links to, in one place. */
import type { Route } from "next";

export const runHref = (run: string) => `/runs/${run}` as Route;
/** What there is about a run beside its jobs' logs. */
export const summaryHref = (run: string) => `/runs/${run}/summary` as Route;

/** The part of a job's address that names a step. */
export const stepHash = (step: string) => `#step-${encodeURIComponent(step)}`;

/** A job with its log: its newest attempt, or the one that is named. `lines` are counted from 1 in the whole log. */
export function jobHref(run: string, job: string, { attempt, lines, step }: { attempt?: string | null; lines?: readonly [first: number, last: number]; step?: string } = {}): Route {
  const hash = step !== undefined ? stepHash(step) : lines ? `#${lines[0]}${lines[1] === lines[0] ? "" : `-${lines[1]}`}` : "";
  return `/runs/${run}/jobs/${job}${attempt ? `?attempt=${attempt}` : ""}${hash}` as Route;
}

export interface LogSpot {
  seq: number;
  row?: number;
  /** A search text to mark. */
  q?: string;
}

/** For whoever knows an attempt and not its job. The page finds the job, and opens at the frame that `spot` names. */
export function logHref(run: string, attempt: string, spot?: LogSpot): Route {
  const query = new URLSearchParams({ attempt });
  if (spot) query.set("seq", String(spot.seq));
  if (spot?.row) query.set("row", String(spot.row));
  if (spot?.q) query.set("q", spot.q);
  return `/runs/${run}?${query}` as Route;
}

/** The whole log as text: a file, or `raw` to read in the browser. */
export const logTextHref = (run: string, attempt: string, raw = false) => `/runs/${run}/attempts/${attempt}/log${raw ? "?raw" : ""}`;
/** The logs of all jobs, as one file. */
export const runTextHref = (run: string) => `/runs/${run}/log`;

export interface RunsFilter {
  /** `organization/repository`. */
  repository?: string;
  /** The base branch for pull requests. */
  branch?: string;
  /** The name of the one that ran. */
  pipeline?: string;
  state?: string;
  /** What started them, as the controller names it. */
  event?: string;
  author?: string;
  /** Only what the reader started. */
  mine?: boolean;
  /** `#482`, the beginning of a commit, a branch, or any text. */
  q?: string;
  /** Where the list goes on from. */
  after?: string;
}

const ALL_RUNS = "/runs" as Route;

/** `at`: the page of the one repository that the list is about, which its address then does not name again. */
export function runsHref({ repository, branch, pipeline, state, event, author, mine, q, after }: RunsFilter = {}, at: Route = ALL_RUNS): Route {
  const query = new URLSearchParams();
  const named = { repository: at === ALL_RUNS ? repository : undefined, branch, pipeline, state, event, author, mine: mine && "1", q, after };
  for (const [name, value] of Object.entries(named)) if (value) query.set(name, value);
  return (query.size ? `${at}?${query}` : at) as Route;
}

export const ALL_REPOSITORIES = "/repositories" as Route;
/** Rows on that page. Beyond that somebody searches. */
export const MOST_REPOSITORIES = 1_000;

export type RepositoryTab = "" | "insights" | "settings";
/** `id` is the controller's own, which stays when a repository is renamed. */
export const repositoryHref = (id: string, tab: RepositoryTab = "") => `/repositories/${id}${tab && `/${tab}`}` as Route;
/** Where its page says what GitHub did not take. */
export const refusedHref = (id: string) => `${repositoryHref(id, "settings")}#refused` as Route;
/** For whoever knows its name alone. The page finds its ID and goes there. */
export const namedRepositoryHref = (slug: string, name: string, tab: RepositoryTab = "") => `/repositories?${new URLSearchParams({ open: `${slug}/${name}`, ...(tab ? { tab } : null) })}` as Route;
