/**
 * The part of the fake controller that adds repositories: GitHub installations, other Git servers, first pipelines and
 * deliveries. Shapes and refusals are those of the running controller, as its own tests recorded them.
 */
import type { BoundSource, Delivery, GithubCommit, GithubRepository, Installation, OnlyOnGithub, PipelineState, Source, Undelivered } from "../../src/api/sources.ts";
import { onGithub } from "./data.ts";

const MINUTE = 60_000;
const onlyOnGithub = (now: number): GithubCommit[] => {
  const commit = (n: number, pr: number | null, ref: string, subject: string | null, minutes: number, on_github: GithubCommit["on_github"]): GithubCommit => ({ sha: `${n}`.repeat(40), pr, ref, subject, author: "dana", at_ms: now - minutes * MINUTE, on_github });
  return [
    commit(4, 31, "notarize", "Sign the macOS build", 9, [onGithub("GitHub Actions", "build (macos-15)", null, now - 9 * MINUTE), onGithub("GitHub Actions", "build (windows-2025)", "failure", now - 9 * MINUTE, 184_000)]),
    commit(3, null, "refs/heads/main", "Build the installer for arm64 too", 190, [onGithub("GitHub Actions", "build (macos-15)", "success", now - 190 * MINUTE, 312_000)]),
    commit(2, 12, "stale", null, 4000, [onGithub("GitHub Actions", "build (macos-15)", null, now - 4000 * MINUTE)]),
  ];
};
const DAY = 86_400_000;
const INSTALLATION = "ins_019b4c7e-0001-7000-8000-000000000001";

export interface Sources {
  installations: Installation[];
  github: GithubRepository[];
  of: Record<string, Source>;
  pipelines: Record<string, PipelineState>;
  deliveries: Record<string, Delivery[]>;
  undelivered: Undelivered["undelivered"];
  onGithub: Record<string, GithubCommit[]>;
  /** Git servers that repositories may come from. */
  destinations: string[];
}

export const STARTER = `schema: 1
on:
  push: { branches: ["main"] }
  pull_request: { branches: ["main"] }
jobs:
  test:
    image: rust:1
    runs_on: { labels: [egress] } # a worker whose jobs may use the network
    env:
      HOME: /tmp
    steps:
      - id: test
        run: cargo test --workspace
`;
const PLAIN = STARTER.replace("rust:1", "debian:stable-slim").replace(/ {4}runs_on.*\n/, "").replace("cargo test --workspace", "ls && echo 'Put the commands that build and test your project here.'");

const git = (remote: string, extra: Partial<BoundSource> = {}): BoundSource => ({
  bound: true,
  kind: "git",
  remote,
  installation: null,
  github_repository_id: null,
  allowed_refs: ["refs/heads/*", "refs/tags/*"],
  pipeline_path: ".sentinel.yml",
  write_refs: null,
  polling: null,
  hook_token_ms: null,
  trust_pinned: false,
  removed: null,
  revoked: false,
  version: 1,
  ...extra,
});
export const fromGithub = (name: string, id: number, extra: Partial<BoundSource> = {}) => git(`https://github.com/acme/${name}.git`, { kind: "github", installation: INSTALLATION, github_repository_id: id, write_refs: { refs: ["refs/heads/main", "refs/tags/*"], chosen: false }, ...extra });

export const pipeline = (extra: Partial<PipelineState> = {}): PipelineState => ({
  state: "valid",
  branch: "main",
  commit: "0123456789abcdef0123456789abcdef01234567",
  path: ".sentinel.yml",
  error: null,
  pipelines: [{ name: null, jobs: ["fmt", "clippy", "test", "package"] }],
  starters: [],
  network: true,
  new_file_url: "https://github.com/acme/app/new/main?filename=.sentinel.yml",
  pull_request: { allowed: true, missing: [] },
  ...extra,
});
export const NO_PIPELINE = pipeline({
  state: "missing",
  pipelines: [],
  starters: [
    { id: "rust", title: "Rust", because: "Cargo.toml", needs_network: true, text: STARTER },
    { id: "any", title: "Any project", because: null, needs_network: false, text: PLAIN },
  ],
});

export function sources(now: number): Sources {
  const seen = (id: number, name: string, days: number, extra: Partial<GithubRepository> = {}): GithubRepository => ({
    id,
    full_name: `acme/${name}`,
    installation: INSTALLATION,
    added: null,
    known: null,
    archived: false,
    default_branch: "main",
    fork: false,
    private: true,
    pushed_ms: now - days * DAY,
    ...extra,
  });
  const delivery = (n: number, extra: Partial<Delivery>): Delivery => ({
    id: `dlv_019b4c7e-00${n}0-7000-8000-000000000001`,
    event: "push",
    state: "dispatched",
    reason: null,
    detail: null,
    attempts: 1,
    ref: "refs/heads/main",
    sha: "89abcdef0123456789abcdef0123456789abcdef",
    subject: "Drop the lock before the lease is renewed",
    run: null,
    received_ms: now - n * 26 * MINUTE,
    settled_ms: now - n * 26 * MINUTE + 1200,
    next_attempt_ms: null,
    ...extra,
  });
  return {
    installations: [{ id: INSTALLATION, account: "acme", kind: "organization", follow: false, state: "active", missing: [], repositories: 2, settings_url: "https://github.com/organizations/acme/settings/installations/42" }],
    github: [
      seen(41_002, "app", 0.01, { added: "app" }),
      seen(41_003, "docs", 0.2),
      seen(41_004, "widget", 2, { private: false }),
      seen(41_005, "infrastructure", 5, { added: "infrastructure" }),
      seen(41_006, "handbook", 40, { known: "handbook" }),
      seen(41_007, "patched-hyper", 90, { fork: true, private: false }),
      seen(41_008, "attic", 900, { archived: true }),
    ],
    of: {
      app: fromGithub("app", 41_002, { version: 3 }),
      infrastructure: fromGithub("infrastructure", 41_005),
      "storefront-web": git("ssh://git@git.example.test/acme/storefront-web.git", {
        allowed_refs: ["refs/heads/main"],
        trust_pinned: true,
        polling: { interval_ms: MINUTE, refs: ["refs/heads/main"], failures: 3, last_error: "the server did not accept the deploy key", next_poll_ms: now + 4 * MINUTE },
      }),
    },
    pipelines: { infrastructure: NO_PIPELINE },
    undelivered: null,
    // Only a repository that never ran shows them.
    onGithub: { app: onlyOnGithub(now), docs: onlyOnGithub(now) },
    deliveries: {
      app: [
        delivery(1, { event: "pull_request", ref: "refs/pull/482/merge", subject: "Renew leases without the global lock" }),
        delivery(2, {}),
        delivery(3, { state: "ignored", reason: "no_trigger", ref: "refs/heads/spike", subject: "Try io_uring" }),
        delivery(4, { state: "failed", reason: "pipeline_invalid", detail: "line 7: jobs.test: unknown key `timeuot`", subject: "Give the tests ten minutes" }),
      ],
    },
    destinations: ["https://git.example.test", "ssh://git@git.example.test"],
  };
}

export interface Reply {
  status: number;
  body: unknown;
}
const ok = (body: unknown, status = 200): Reply => ({ status, body });
const refuse = (status: number, code: string, message: string, details?: object): Reply => ({ status, body: { code, message, details } });
const missing = refuse(404, "not_found", "not found");

/** `/tenants/{t}/github/…`. */
export function installationRoute(it: Sources, repos: { id: string; name: string }[], method: string, what: string, id: string, query: URLSearchParams, body: any): Reply {
  if (what === "installations") {
    if (!id) return ok({ installations: it.installations });
    const found = it.installations.find((each) => each.id === id);
    if (!found) return missing;
    if (method === "DELETE") {
      it.installations = it.installations.filter((each) => each !== found);
      return ok({ released: true });
    }
    found.follow = body.follow;
    if (found.follow) for (const each of it.github) if (!each.added && !each.archived) add(it, repos, each);
    found.repositories = it.github.filter(({ added }) => added).length;
    return ok(found);
  }
  if (what !== "repositories") return missing;
  if (method === "GET") return ok({ repositories: it.github.filter(({ installation }) => !query.has("installation") || installation === query.get("installation")), truncated: false });
  const wanted = (body.repositories as number[]).map((each) => it.github.find((repository) => repository.id === each));
  const archived = wanted.find((each) => each?.archived);
  if (archived) return refuse(409, "conflict", "the repository is archived", { reason: "archived", repository: archived.id });
  return ok({
    repositories: wanted.map((each) => {
      const state = each!.added ? "already" : "added";
      return { id: each!.id, name: each!.added ?? add(it, repos, each!), repository: `repo_${each!.id}`, state };
    }),
  });
}

function add(it: Sources, repos: { id: string; name: string }[], each: GithubRepository): string {
  const name = each.full_name.split("/")[1]!;
  each.added = name;
  repos.push({ id: `repo_${each.id}`, name });
  it.of[name] = fromGithub(name, each.id);
  it.pipelines[name] ??= NO_PIPELINE;
  return name;
}

const destinationOf = (remote: string) => /^(https:\/\/|ssh:\/\/[^/]*@)[^/]+/.exec(remote)?.[0] ?? remote;

/** `POST /tenants/{t}/repos` with a source. */
export function createFrom(it: Sources, name: string, source: any): Reply | null {
  if (!/^(https|ssh):\/\/[^/]+\/.+/.test(source.remote)) return refuse(400, "invalid_request", "remote must be https://host/path or ssh://user@host/path");
  const destination = destinationOf(source.remote);
  if (!it.destinations.includes(destination)) return refuse(409, "conflict", "a platform administrator has to allow this Git server first", { reason: "destination_not_allowed", destination });
  it.of[name] = git(source.remote, {
    trust_pinned: Boolean(source.trust),
    ...(source.allowed_refs ? { allowed_refs: source.allowed_refs } : null),
    ...(source.pipeline_path ? { pipeline_path: source.pipeline_path } : null),
    polling: source.polling ? { ...source.polling, failures: 0, last_error: null, next_poll_ms: Date.now() + source.polling.interval_ms } : null,
  });
  it.pipelines[name] = { ...NO_PIPELINE, new_file_url: null, pull_request: null };
  return null;
}

/** `/tenants/{t}/repos/{r}/{source,pipeline,deliveries,on-github}`; null when it is none of them. */
export function sourceRoute(it: Sources, name: string, method: string, what: string, more: string, body: any, admin: boolean): Reply | null {
  const source = it.of[name];
  if (what === "deliveries") return ok({ deliveries: it.deliveries[name] ?? [] });
  if (what === "on-github") return ok({ commits: it.onGithub[name] ?? [] } satisfies OnlyOnGithub);
  if (what === "undelivered") return admin ? ok({ undelivered: it.undelivered } satisfies Undelivered) : refuse(403, "forbidden", "not permitted");
  if (what === "pipeline") {
    if (!admin) return refuse(403, "forbidden", "not permitted");
    if (!source?.bound) return refuse(409, "conflict", "the repository has no source", { reason: "no_source" });
    if (source.polling?.failures) return refuse(502, "unavailable", source.polling.last_error!);
    const state = (it.pipelines[name] ??= pipeline());
    if (more !== "pull-request") return ok(state);
    if (!body.text.startsWith("schema: 1")) return refuse(400, "invalid_request", "line 1: the first key must be `schema: 1`", { line: 1 });
    return ok({ pull_request: { base: "main", branch: "sentinel/first-pipeline", head: "59e03f193c9218360b57263d2c99b738a5e83a5b", number: 12, state: "opened", url: `https://github.com/acme/${name}/pull/12` } });
  }
  if (what !== "source") return null;
  if (method === "GET") return ok(source ?? { bound: false });
  if (!admin) return refuse(403, "forbidden", "not permitted");
  if (!source?.bound) return missing;
  if (more === "hook-token") {
    source.hook_token_ms = method === "DELETE" ? null : Date.now();
    return ok(method === "DELETE" ? { revoked: true } : { token: `sntl_hook_${"3d".repeat(24)}`, url: `https://ci.example.test/api/v1/intake/rep_${name}` });
  }
  if (method === "DELETE") {
    Object.assign(source, { removed: "removed", revoked: true, polling: null, hook_token_ms: null });
    return ok({ removed: true });
  }
  if (body.version !== source.version) return refuse(409, "conflict", "the source changed meanwhile", { reason: "version" });
  const { version: _, credential: __, trust, polling, write_refs, ...rest } = body;
  if (write_refs !== undefined) source.write_refs = write_refs ? { refs: write_refs, chosen: true } : { refs: ["refs/heads/main", "refs/tags/*"], chosen: false };
  Object.assign(source, rest, { version: source.version + 1, removed: null, revoked: false, ...(trust === undefined ? null : { trust_pinned: Boolean(trust) }) });
  if (polling !== undefined) source.polling = polling && { ...polling, failures: 0, last_error: null, next_poll_ms: Date.now() + polling.interval_ms };
  return ok(source);
}
