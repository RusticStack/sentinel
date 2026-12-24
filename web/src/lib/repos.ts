import { api } from "./api.ts";

export interface RepoList { repos: { id: string; name: string }[] }

export async function loadRepos(slug: string): Promise<RepoList> {
  const path = `/api/v1/tenants/${encodeURIComponent(slug)}/repos`;
  const repos: RepoList["repos"] = [];
  let after: string | null = null;
  do {
    const page: RepoList & { next: string | null } = await api(after ? `${path}?after=${after}` : path);
    repos.push(...page.repos);
    after = page.next;
  } while (after);
  repos.sort((a, b) => a.name.localeCompare(b.name));
  return { repos };
}
