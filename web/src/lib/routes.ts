/** Every address the interface links to, in one place. */
import type { Route } from "next";

export const runHref = (run: string) => `/runs/${run}` as Route;

export interface LogSpot {
  seq: number;
  row?: number;
  /** A search text to mark. */
  q?: string;
}

/** An attempt's log, at one line when `spot` names it. */
export function logHref(run: string, attempt: string, spot?: LogSpot): Route {
  const query = new URLSearchParams();
  if (spot) query.set("seq", String(spot.seq));
  if (spot?.row) query.set("row", String(spot.row));
  if (spot?.q) query.set("q", spot.q);
  return `/runs/${run}/logs/${attempt}${query.size ? `?${query}` : ""}` as Route;
}

export interface FeedFilter {
  /** `organization/repository`. */
  repo?: string;
  by?: "ref" | "pr" | "sha";
  q?: string;
  state?: string;
  /** Where the page goes on from. */
  after?: string;
}

export function feedHref(filter: FeedFilter = {}): Route {
  const query = new URLSearchParams();
  for (const [name, value] of Object.entries(filter)) if (value) query.set(name, value);
  return (query.size ? `/?${query}` : "/") as Route;
}
