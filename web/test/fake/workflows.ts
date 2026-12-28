/**
 * The part of the fake controller that reads a repository's GitHub Actions workflows and moves their jobs. Shapes and
 * refusals are those of `crates/sentinel-api/src/workflows.rs`; GitHub itself is not imitated here.
 */
import type { LabelChange, WorkflowJob, Workflows } from "../../src/api/sources.ts";
import type { Reply } from "./sources.ts";

const COMMIT = "4d1f7c0a9be2f6635f0f1b1f6f0f5a2b8b1c9e77";
const LARGE = "sentinel-4vcpu-ubuntu-2404";

const job = (name: string, line: number, runs_on: string[], extra: Partial<WorkflowJob> = {}): WorkflowJob => ({
  job: name,
  name: null,
  line,
  runs_on,
  group: null,
  standing: "movable",
  to: { label: LARGE, change: null, microvm: false },
  blocked: null,
  runners: [{ runs_on, label: LARGE }],
  delivers: [],
  uses: { actions: ["actions/checkout@v5"], workflow: null, container: null, services: [], docker: false, secrets: [], environment: null, permissions: { contents: "read" } },
  ...extra,
});
const stays = (reason: string, note: string): Partial<WorkflowJob> => ({ standing: "blocked", to: null, blocked: { reason, note } });

export const workflows = (extra: Partial<Workflows> = {}): Workflows => ({
  schema: "sentinel.workflow-inventory/1",
  commit: COMMIT,
  default_branch: "main",
  private: true,
  runner_mode: false,
  missing: [],
  workflows: [
    {
      path: ".github/workflows/ci.yml",
      name: "CI",
      events: ["push", "pull_request"],
      jobs: [
        job("lint", 9, ["ubuntu-24.04"], { standing: "sentinel", runs_on: [LARGE], to: null }),
        job("test", 18, ["ubuntu-latest"], { to: { label: LARGE, change: "`latest` is pinned to Ubuntu 24.04", microvm: false } }),
        job("integration", 41, ["ubuntu-22.04"], { to: { label: LARGE, change: "the class runs Ubuntu 24.04, not 22.04", microvm: true } }),
        job("bundle-for-macos", 66, ["macos-15"], stays("macos", "Sentinel has no macOS class")),
        job("compatibility", 84, ["${{ matrix.os }}"], stays("matrix", "its matrix runs it on different runners, and runs-on is one value for all of them")),
      ],
    },
    {
      path: ".github/workflows/release.yml",
      name: "Release",
      events: ["release"],
      jobs: [job("publish", 12, ["ubuntu-24.04"], { delivers: ["it runs on the `release` event", "it uses `docker/build-push-action`"] }), job("notify", 40, ["self-hosted", "linux"], stays("no_class", "no Sentinel class matches the label set"))],
    },
    { path: ".github/workflows/nightly.yml", error: "line 14: a mapping key is repeated" },
  ],
  ...extra,
});

const refuse = (status: number, code: string, message: string, details = {}): Reply => ({ status, body: { code, message, details } });

/** `/tenants/{t}/repos/{r}/workflows…` for an administrator. */
export function workflowRoute(of: Workflows, name: string, more: string, body: any): Reply {
  if (!more) return { status: 200, body: of };
  const all = of.workflows.flatMap((each) => ("jobs" in each ? each.jobs.map((one) => ({ ...one, workflow: each.path })) : []));
  const named: { workflow: string; job: string }[] | undefined = body.jobs;
  const movable = all.filter(({ standing }) => standing === "movable");
  const jobs = named ? movable.filter((each) => named.some((one) => one.workflow === each.workflow && one.job === each.job)) : movable.filter(({ delivers }) => !delivers.length);
  const change: LabelChange = {
    schema: "sentinel.runner-labels/1",
    commit: of.commit,
    jobs,
    held: named ? [] : movable.filter(({ delivers }) => delivers.length).map(({ workflow, job, delivers }) => ({ workflow, job, delivers })),
    workflows: [...new Set(jobs.map(({ workflow }) => workflow))].map((path) => ({
      path,
      diff: `--- a/${path}\n+++ b/${path}\n${jobs.filter(({ workflow }) => workflow === path).map(({ job, line, runs_on, to }) => `@@ -${line},3 +${line},3 @@\n   ${job}:\n-    runs-on: ${runs_on.join(", ")}\n+    runs-on: ${to!.label}\n     steps:\n`).join("")}`,
    })),
  };
  if (more === "preview") return { status: 200, body: change };
  if (!of.private) return refuse(409, "conflict", "Sentinel runs jobs of private repositories only", { reason: "public" });
  if (!of.runner_mode) return refuse(409, "conflict", "runner mode is off, so a moved job would wait forever", { reason: "runner_mode_off" });
  if (of.missing.length) return refuse(409, "conflict", "the GitHub App's installation may not open this pull request", { reason: "permissions", missing: of.missing });
  if (body.commit !== of.commit) return refuse(409, "conflict", "the default branch's workflows are not the ones previewed; preview them again", { reason: "stale", commit: of.commit });
  return { status: 200, body: { ...change, pull_request: { number: 31, url: `https://github.com/acme/${name}/pull/31`, branch: "sentinel/runner-labels", base: "main", head: "9a0d1c2b3e4f5061728394a5b6c7d8e9f0a1b2c3", state: "opened" } } };
}
