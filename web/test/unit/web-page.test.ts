import assert from "node:assert/strict";
import { test } from "node:test";
import { sourceOf } from "../../src/features/runs/web-page.ts";

const run = { sha: "4f1c", ref: "refs/heads/feature/a#b", pr: null };
const page = (forge: "github" | "gitlab" | "gitea") => ({ forge, url: `https://${forge}.example/acme/app` });

test("each kind of server has its own addresses", () => {
  assert.deepEqual(sourceOf({ ...run, web_page: page("github") }), { commit: "https://github.example/acme/app/commit/4f1c", branch: "https://github.example/acme/app/tree/feature/a%23b", pull: undefined });
  assert.deepEqual(sourceOf({ ...run, web_page: page("gitlab") }), { commit: "https://gitlab.example/acme/app/-/commit/4f1c", branch: "https://gitlab.example/acme/app/-/tree/feature/a%23b", pull: undefined });
  assert.equal(sourceOf({ ...run, web_page: page("gitea") }).branch, "https://gitea.example/acme/app/src/branch/feature/a%23b");
  assert.equal(sourceOf({ ...run, ref: "refs/tags/v1", web_page: page("gitea") }).branch, "https://gitea.example/acme/app/src/tag/v1");
});

test("the branch of a pull request may be in another repository, so only the pull request has an address", () => {
  const { branch, pull } = sourceOf({ ...run, ref: "refs/heads/main", pr: 12, web_page: page("github") });
  assert.deepEqual([branch, pull], [undefined, "https://github.example/acme/app/pull/12"]);
});

test("nothing is linked where the server is not known", () => assert.deepEqual(sourceOf({ ...run, web_page: null }), {}));
