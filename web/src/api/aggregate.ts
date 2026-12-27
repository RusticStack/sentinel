/** The JSON of the run page's aggregate (`src/app/aggregate`, written in Go). Each part carries its own failure. */
import type { Loaded } from "./loaded.ts";
import type { Artifacts, AttemptCaches, AttemptId, AttemptSteps, JobId, Pipeline, RunId, RunPage } from "./types.ts";
import type { FlakyTests } from "./work.ts";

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
