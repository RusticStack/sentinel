import type { Run, WebPage } from "../../api/types.ts";

/** How the addresses of a repository go on. A branch and a tag have one address, except on Gitea. */
const PATHS: Record<WebPage["forge"], { commit: string; branch: string; tag: string; pull: string }> = {
  github: { commit: "/commit/", branch: "/tree/", tag: "/tree/", pull: "/pull/" },
  gitlab: { commit: "/-/commit/", branch: "/-/tree/", tag: "/-/tree/", pull: "/-/merge_requests/" },
  gitea: { commit: "/commit/", branch: "/src/branch/", tag: "/src/tag/", pull: "/pulls/" },
};

/** Where the commit, the branch and the pull request of a run are read. Undefined for what has no address that is known. */
export function sourceOf({ web_page: page, sha, ref, pr }: Pick<Run, "web_page" | "sha" | "ref" | "pr">): { commit?: string; branch?: string; pull?: string } {
  if (!page) return {};
  const paths = PATHS[page.forge];
  const [, kind, name] = /^refs\/(heads|tags)\/(.+)$/.exec(ref ?? "") ?? [];
  return {
    commit: `${page.url}${paths.commit}${sha}`,
    // The branch of a pull request can be in another repository, and nothing says which.
    branch: name && pr === null ? `${page.url}${kind === "tags" ? paths.tag : paths.branch}${name.split("/").map(encodeURIComponent).join("/")}` : undefined,
    pull: pr === null ? undefined : `${page.url}${paths.pull}${pr}`,
  };
}
