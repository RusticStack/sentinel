/** Every address the interface links to, in one place. */
import type { Route } from "next";

export const runHref = (run: string) => `/runs/${run}` as Route;
/** What there is about a run beside its jobs' logs. */
export const summaryHref = (run: string) => `/runs/${run}/summary` as Route;

/** A job with its log: its newest attempt, or the one that is named. `lines` are counted from 1 in the whole log. */
export function jobHref(run: string, job: string, { attempt, lines }: { attempt?: string | null; lines?: readonly [first: number, last: number] } = {}): Route {
  const hash = lines ? `#${lines[0]}${lines[1] === lines[0] ? "" : `-${lines[1]}`}` : "";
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

export interface RunsFilter {
  /** `organization/repository`. */
  repository?: string;
  state?: string;
  /** Only what the reader started. */
  mine?: boolean;
  /** `#482`, the beginning of a commit, a branch, or any text. */
  q?: string;
  /** Where the list goes on from. */
  after?: string;
  /** The run whose panel is open. */
  run?: string;
}

export function runsHref({ repository, state, mine, q, after, run }: RunsFilter = {}): Route {
  const query = new URLSearchParams();
  for (const [name, value] of Object.entries({ repository, state, mine: mine && "1", q, after, run })) if (value) query.set(name, value);
  return (query.size ? `/runs?${query}` : "/runs") as Route;
}

/** For the pages that are not rebuilt yet. */
export const feedHref = ({ repo }: { repo: string }) => runsHref({ repository: repo });
