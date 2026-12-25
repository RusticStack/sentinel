/** The JSON of the two page aggregates (`src/app/aggregate`, written in Go). Each part carries its own failure. */
import type { Loaded } from "./loaded.ts";
import type { Artifacts, AttemptCaches, Failure, Pipeline, RunId, RunSummary } from "./types.ts";

export interface RunDetails {
  /** Where the run came from: the run document itself holds only ids. */
  origin: Loaded<{ tenant: string; repository: string }>;
  source: Loaded<{ ref: string | null; pr: number | null }>;
  pipeline: Loaded<Pipeline>;
  artifacts: Loaded<Artifacts>;
  /** One entry per job whose current attempt failed, timed out or could not run. */
  failures: { job: string; name: string; attempt: string; failure: Loaded<Failure> }[];
  /** One entry per job whose current attempt has settled. */
  caches: { job: string; name: string; attempt: string; caches: Loaded<AttemptCaches> }[];
  /** Failed jobs beyond the aggregate's bound, which it did not read. */
  omitted: number;
}

export interface FeedRun extends RunSummary {
  tenant: string;
  repository: string;
}

export interface Feed {
  /** The newest runs across repositories, newest first. */
  runs: FeedRun[];
  repositories: { tenant: string; name: string }[];
  /** Repositories whose runs could not be read; the feed says so instead of leaving them out silently. */
  failed: { tenant: string; repository: string | null; error: { status: number; code: string; message: string } }[];
  /** Repositories beyond the aggregate's bound, which it did not read. */
  unread: number;
}

export const runDetailsPath = (id: RunId) => `/aggregate/run/${id}`;
export const FEED_PATH = "/aggregate/feed";
