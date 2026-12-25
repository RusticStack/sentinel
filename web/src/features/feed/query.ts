import type { FeedFilter } from "@/lib/routes.ts";

export interface FeedQuery extends FeedFilter {
  /** Why the search cannot run as asked. */
  problem?: string;
}

const REPO = /^[A-Za-z0-9._-]{1,100}\/[A-Za-z0-9._-]{1,100}$/;
const RUN = /^run_[0-9a-f-]{36}$/;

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
    if (!query.repo) query.problem = "Choose a repository to search in.";
    else if (query.by === "pr" && !/^[1-9]\d{0,9}$/.test(q)) query.problem = "A pull request is a number, such as 128.";
    else if (query.by === "sha" && !/^[0-9a-f]{7,64}$/i.test(q)) query.problem = "Give at least the first 7 characters of the commit.";
  }
  const before = one("before");
  if (query.repo && RUN.test(before)) query.before = before;
  return query;
}
