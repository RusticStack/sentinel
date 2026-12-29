/** Starting a run by hand: what each branch of the fake repositories lets somebody start. */
import type { Startable, StartablePipeline } from "../../src/api/types.ts";
import { job, run, runId, type World } from "./data.ts";

const pipeline = (name: string | null, jobs: string[], extra: Partial<StartablePipeline> = {}): StartablePipeline => ({ name, manual: true, secrets: false, jobs, inputs: [], ...extra });

const ON_MAIN: StartablePipeline[] = [
  pipeline(null, ["lint", "test", "build"], { manual: false }),
  pipeline("deploy", ["build", "deploy-to-staging-environment", "smoke"], {
    inputs: [
      { name: "note", type: "string", description: null, default: "", min_length: 0, max_length: 80 },
      { name: "slow_tests", type: "boolean", description: "Also the ones that take an hour", default: false },
      { name: "target", type: "choice", description: "Where it goes", default: null, values: ["staging", "production"] },
      { name: "version", type: "string", description: "The tag to deploy", default: null, min_length: 2, max_length: 40 },
      { name: "workers", type: "integer", description: null, default: 2, min: 1, max: 8 },
    ],
  }),
  pipeline("nightly", ["soak"]),
  pipeline("publish", ["push"], { secrets: true }),
];
const BRANCHES: Record<string, Partial<Startable>> = {
  main: { pipelines: ON_MAIN },
  "checkout/one-page-with-saved-addresses": { pipelines: [pipeline("nightly", ["soak"])] },
  "only-pushes": { pipelines: [ON_MAIN[0]!] },
  "only-secrets": { pipelines: [ON_MAIN[3]!] },
  broken: { state: "invalid", pipeline: null, error: { line: 7, message: "jobs.test.timeuot: unknown key" } },
  bare: { state: "missing", pipeline: null },
};

export type Answer = { status: number; code?: string; message?: string; details?: object; body?: unknown };

export function start(asked: string | null): Answer {
  const branch = asked ?? "main";
  const found = BRANCHES[branch];
  if (!found) return { status: 409, code: "conflict", message: `the repository has no branch \`${branch}\``, details: { reason: "no_branch" } };
  const body: Startable = {
    ...{ path: ".sentinel.yml", default_branch: "main", branches: Object.keys(BRANCHES), more_branches: false, branch, state: "valid", error: null, pipelines: [], pipeline: `# as on ${branch}` },
    source: { repo: "https://github.com/acme/app.git", sha: "41f0c2e9".repeat(5), ref: `refs/heads/${branch}` },
    ...found,
  };
  return { status: 200, body };
}

let made = 0;
/** Like the controller, it takes back what it gave, and names the input it refuses. */
export function dispatch(state: World, repo: string, body: { pipeline: string; name?: string; source: Startable["source"]; inputs: Record<string, unknown> }): Answer {
  const branch = body.source!.ref.replace("refs/heads/", "");
  const found = BRANCHES[branch]?.pipelines?.find((each) => (each.name ?? undefined) === body.name);
  if (!found || body.pipeline !== `# as on ${branch}`) return { status: 400, code: "invalid_request", message: "pipeline: the document declares no such pipeline" };
  if (body.inputs.version === "v0") return { status: 400, code: "invalid_request", message: "inputs.version: 3 to 40 bytes" };
  const now = Date.now();
  const n = 9000 + ++made;
  const by = run(n, repo, "pending", now, { trigger: "manual", ref: body.source!.ref, pr: null, subject: null, author: null }, found.jobs.map((name, i) => job(n * 10 + i, name, i ? "blocked" : "queued", now, i ? [] : [0])), { number: 1200 + made, pipeline: found.name, sha: body.source!.sha });
  const like = [...state.runs.values()][0]!;
  state.runs.set(runId(n), { ...like, run: { ...by, queued_ms: now } as (typeof like)["run"] });
  return { status: 201, body: { id: runId(n) } };
}
