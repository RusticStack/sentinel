/** The controller's JSON about where repositories come from: GitHub installations, Git servers, first pipelines, deliveries. */
import type { GithubCheck } from "./types.ts";

export interface Installation {
  id: string;
  /** The organization or person on GitHub. */
  account: string;
  kind: "organization" | "user";
  /** Every repository is added, present and future. */
  follow: boolean;
  state: "active" | "suspended" | "permissions";
  /** Permissions its owner has not accepted yet. */
  missing: string[];
  /** Added now. */
  repositories: number;
  settings_url: string;
}

export interface Installations {
  installations: Installation[];
}

export interface GithubRepository {
  id: number;
  full_name: string;
  installation: string;
  /** Its name here, while it is added. */
  added: string | null;
  /** Its name here from before it was removed. */
  known: string | null;
  archived: boolean;
  default_branch: string;
  fork: boolean;
  private: boolean;
  pushed_ms: number | null;
}

export interface GithubRepositories {
  /** The newest push first. */
  repositories: GithubRepository[];
  truncated: boolean;
}

export interface AddedRepositories {
  repositories: { id: number; name: string; repository: string; state: "added" | "already" }[];
}

export interface Polling {
  interval_ms: number;
  refs: string[];
  failures: number;
  last_error: string | null;
  next_poll_ms: number | null;
}

export interface BoundSource {
  bound: true;
  kind: "github" | "git";
  remote: string;
  installation: string | null;
  github_repository_id: number | null;
  allowed_refs: string[];
  pipeline_path: string;
  /** Where a job's GitHub token may write; null where the repository has no such tokens. Not `chosen`: the default branch and tags. */
  write_refs: { refs: string[]; chosen: boolean } | null;
  polling: Polling | null;
  /** When the token of the Git hook was made. */
  hook_token_ms: number | null;
  trust_pinned: boolean;
  /** `access_lost`: GitHub no longer shows it to the App. It returns by itself when that changes. */
  removed: "removed" | "access_lost" | null;
  revoked: boolean;
  version: number;
}

/** What a repository's jobs may hold together of each worker. */
export interface RepositoryBound {
  /** Its own value; null where it has what its pools say. */
  percent: number | null;
  pools: { name: string; percent: number }[];
}

export type Credential = { kind: "none" } | { kind: "https"; username: string; secret: string } | { kind: "ssh"; private_key: string };

export type Source = { bound: false } | BoundSource;

export interface Starter {
  id: string;
  title: string;
  /** The file that suggested it. */
  because: string | null;
  needs_network: boolean;
  text: string;
}

export interface PipelineState {
  state: "missing" | "invalid" | "valid" | "empty";
  branch: string;
  commit: string | null;
  path: string;
  error: { line: number | null; message: string } | null;
  pipelines: { name: string | null; jobs: string[] }[];
  /** The best first; the last fits anything. */
  starters: Starter[];
  /** Whether a worker gives jobs the network. */
  network: boolean;
  /** GitHub's own page for a new file. */
  new_file_url: string | null;
  pull_request: { allowed: boolean; missing: string[] } | null;
}

export interface OpenedPullRequest {
  pull_request: { number: number; url: string; state: "opened" | "updated"; branch: string; base: string };
}

export interface Delivery {
  id: string;
  event: string;
  state: "pending" | "ready" | "ignored" | "failed" | "dispatched";
  reason: string | null;
  /** Words for the author, from the repository. */
  detail: string | null;
  attempts: number;
  ref: string | null;
  sha: string | null;
  subject: string | null;
  run: string | null;
  received_ms: number;
  settled_ms: number | null;
  /** When an open one is looked at again. */
  next_attempt_ms: number | null;
}

/** The last webhook of a repository as GitHub tells it, when it did not arrive. */
export interface Undelivered {
  undelivered: { event: string | null; at_ms: number | null; status: string | null; status_code: number | null } | null;
}

export interface Deliveries {
  deliveries: Delivery[];
}

/** A commit without a run here that others checked on GitHub: the newest pushed to the default branch, and that of each open pull request. */
export interface GithubCommit {
  sha: string;
  pr: number | null;
  /** The branch pushed to as a full name, or the pull request's own as a bare one. */
  ref: string;
  subject: string | null;
  author: string | null;
  at_ms: number;
  on_github: GithubCheck[];
}

export interface OnlyOnGithub {
  commits: GithubCommit[];
}

/** A job of a GitHub Actions workflow, and whether it could run on a Sentinel runner. */
export interface WorkflowJob {
  job: string;
  name: string | null;
  line: number;
  /** `runs-on` as it is written. */
  runs_on: string[];
  group: string | null;
  standing: "sentinel" | "movable" | "blocked";
  /** `change`: how the runner differs from the one the label asked for. */
  to: { label: string; change: string | null; microvm: boolean } | null;
  blocked: { reason: string; note: string } | null;
  /** Every runner a matrix chooses, or the one there is. */
  runners: { runs_on: string[]; label?: string; reason?: string }[];
  /** Why it looks like a job that publishes or deploys: "it uses `docker/login-action`". */
  delivers: string[];
  uses: { actions: string[]; workflow: string | null; container: string | null; services: string[]; docker: boolean; secrets: string[]; environment: string | null; permissions: Record<string, string> };
}

export type Workflow = { path: string; name: string | null; events: string[]; jobs: WorkflowJob[] } | { path: string; error: string };

export interface Workflows {
  schema: string;
  commit: string;
  default_branch: string;
  private: boolean;
  runner_mode: boolean;
  /** What the GitHub App may not do yet that a pull request needs. */
  missing: string[];
  workflows: Workflow[];
}

/** What moving the chosen jobs would change. */
export interface LabelChange {
  schema: string;
  commit: string;
  jobs: (WorkflowJob & { workflow: string })[];
  /** Left out because they look like they publish or deploy, until somebody names them. */
  held: { workflow: string; job: string; delivers: string[] }[];
  workflows: { path: string; diff: string }[];
}

export interface LabelPullRequest extends LabelChange {
  pull_request: { number: number; url: string; branch: string; base: string; head: string; state: "opened" | "updated" };
}
