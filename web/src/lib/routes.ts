/** Every address the interface links to, in one place. */
import type { Route } from "next";

export const runHref = (run: string) => `/runs/${run}` as Route;

export interface LogSpot {
  seq: number;
  row?: number;
  /** The last line, where several are named. */
  to?: { seq: number; row: number };
  /** A search text to mark. */
  q?: string;
}

/** An attempt's log, at one line when `spot` names it. */
export function logHref(run: string, attempt: string, spot?: LogSpot): Route {
  const query = new URLSearchParams();
  if (spot) query.set("seq", String(spot.seq));
  if (spot?.row) query.set("row", String(spot.row));
  if (spot?.to) query.set("to", `${spot.to.seq}.${spot.to.row}`);
  if (spot?.q) query.set("q", spot.q);
  return `/runs/${run}/logs/${attempt}${query.size ? `?${query}` : ""}` as Route;
}

/** The whole log as text. */
export const logDownloadHref = (run: string, attempt: string) => `/runs/${run}/logs/${attempt}/download`;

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
