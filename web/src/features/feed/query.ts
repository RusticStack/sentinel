import type { RunState } from "@/api/types.ts";
import type { FeedFilter } from "@/lib/routes.ts";

export interface FeedQuery extends FeedFilter {
  /** Why the search cannot run as asked. */
  problem?: string;
}

export const RUN_STATES: RunState[] = ["pending", "active", "passed", "failed", "infra_failed", "timed_out", "canceled", "skipped"];

const REPO = /^[A-Za-z0-9._-]{1,100}\/[A-Za-z0-9._-]{1,128}$/;
/** The controller's own mark for a place in the list, which it judges itself. */
const CURSOR = /^[\w.-]{1,200}$/;

/** The feed's filter from the address. What the controller would refuse is explained here instead. */
export function parseFeedQuery(raw: Record<string, string | string[] | undefined>): FeedQuery {
  const one = (name: string) => {
    const value = raw[name];
    return typeof value === "string" ? value.trim() : "";
  };
  const query: FeedQuery = {};
  const repo = one("repo");
  if (REPO.test(repo)) query.repo = repo;
  const by = one("by");
  query.by = by === "pr" || by === "sha" ? by : "ref";
  // People write pull requests as "#12".
  const q = query.by === "pr" ? one("q").replace(/^#/, "") : one("q");
  if (q) {
    query.q = q;
    if (query.by === "pr" && !/^[1-9]\d{0,9}$/.test(q)) query.problem = "A pull request is a number, such as 128.";
    else if (query.by === "sha" && !/^[0-9a-f]{7,64}$/i.test(q)) query.problem = "Give at least the first 7 characters of the commit.";
    else if (query.by !== "ref" && !query.repo) query.problem = "Choose a repository to search in.";
  }
  const state = RUN_STATES.find((each) => each === one("state"));
  // A search by pull request or commit has every state: the controller combines neither with one.
  if (state && !(q && query.by !== "ref")) query.state = state;
  const after = one("after");
  if (CURSOR.test(after)) query.after = after;
  return query;
}

const PAGE = 50;

/** The controller's list that answers a query: one repository's by pull request or commit, else everybody's. */
export function feedPath({ repo, by, q, state, after, problem }: FeedQuery): string {
  const search = new URLSearchParams({ limit: String(PAGE) });
  if (after) search.set("after", after);
  if (q && !problem && by !== "ref") {
    const [tenant = "", name = ""] = repo!.split("/", 2);
    search.set(by!, q);
    return `/api/v1/tenants/${encodeURIComponent(tenant)}/repos/${encodeURIComponent(name)}/runs?${search}`;
  }
  if (repo) search.set("repository", repo);
  if (state) search.set("state", state);
  if (q && !problem) search.set("branch", q);
  return `/api/v1/runs?${search}`;
}
