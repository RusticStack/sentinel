/** The JSON of the run page's aggregate (`src/app/aggregate`, written in Go). Each part carries its own failure. */
import type { Loaded } from "./loaded.ts";
import type { Artifacts, AttemptCaches, Failure, Pipeline, RunId } from "./types.ts";

export interface RunDetails {
  pipeline: Loaded<Pipeline>;
  artifacts: Loaded<Artifacts>;
  /** One entry per job whose current attempt failed, timed out or could not run. */
  failures: { job: string; name: string; attempt: string; failure: Loaded<Failure> }[];
  /** One entry per job whose current attempt has settled. */
  caches: { job: string; name: string; attempt: string; caches: Loaded<AttemptCaches> }[];
  /** Failed jobs beyond the aggregate's bound, which it did not read. */
  omitted: number;
}

export const runDetailsPath = (id: RunId) => `/aggregate/run/${id}`;
