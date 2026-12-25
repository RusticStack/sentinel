/**
 * A controller that serves `world()` over the real API's paths, and fails on request: `POST /__fake/...` changes the
 * world or breaks an endpoint, which is how a test makes happen what a healthy controller never does.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { JobState, RunState } from "../../src/api/types.ts";
import { accountRoute, type Answer, publicRoute } from "./account.ts";
import { type World, world } from "./data.ts";
import { GrowingLog, page, search } from "./log.ts";
import { arrange, handle, office } from "./office.ts";

const SESSION = "__Host-sentinel_session";
const OUTCOMES = ["passed", "failed", "infra_failed", "timed_out", "canceled", "skipped"];

interface Break {
  /** A part of the request's path and query. */
  match: string;
  /** 0 closes the connection without an answer. */
  status: number;
  body?: unknown;
  times: number;
}

export interface Fake {
  server: Server;
  world: () => World;
}

export function fakeController(): Fake {
  let state = world();
  let books = office();
  let breaks: Break[] = [];
  let seen: string[] = [];
  let waiting = new Set<() => void>();

  const wake = () => {
    const woken = waiting;
    waiting = new Set();
    for (const each of woken) each();
  };

  const server = createServer(async (request, response) => {
    const url = new URL(request.url!, "http://controller");
    const path = url.pathname;
    const gone = new AbortController();
    response.on("close", () => gone.abort());
    const send = (status: number, body: unknown, headers: Record<string, string> = {}) => {
      if (!response.writableEnded) response.writeHead(status, { "content-type": "application/json", ...headers }).end(JSON.stringify(body));
    };
    const refuse = (status: number, code: string, message: string, details?: object) => send(status, { code, message, details });

    if (path.startsWith("/__fake/")) return control(path.slice(8), await body(request), send);
    seen.push(`${request.method} ${request.url}`);

    const broken = breaks.find((each) => each.times > 0 && request.url!.includes(each.match));
    if (broken) {
      broken.times--;
      if (broken.status === 0) return void request.socket.destroy();
      return send(broken.status, broken.body ?? { code: "internal", message: "the store is unavailable" });
    }

    const key = `${request.method} ${path}`;
    const reply = ({ status, body, headers }: Answer) =>
      typeof body === "string" ? void response.writeHead(status, headers).end(body) : send(status, body, headers);
    const signedIn = state.signedIn && Boolean(request.headers.cookie?.includes(`${SESSION}=fake`));
    // Read once, and only here: sign-in and the account routes take one, the others ignore it.
    const input = request.method === "GET" ? {} : await body(request);
    const open = publicRoute(state, key, url, input, signedIn);
    if (open) return reply(open);
    if (path === "/api/v1/health") return send(200, { ok: true, github_sign_in: true });
    if (path === "/api/v1/login") {
      const { username, password } = input as { username: string; password: string };
      if (username !== "dana" || password !== "correct horse") return refuse(401, "unauthenticated", "sign-in refused");
      state.signedIn = true;
      return send(200, { user: "usr_1", csrf: state.csrf }, { "set-cookie": `${SESSION}=fake; Secure; HttpOnly; SameSite=Strict; Path=/` });
    }
    if (!signedIn) return refuse(401, "unauthenticated", "sign in first");
    if (request.method !== "GET" && request.headers["x-sentinel-csrf"] !== state.csrf) return refuse(403, "forbidden", "missing or wrong CSRF header");
    if (path === "/api/v1/logout") {
      state.signedIn = false;
      return send(200, { ok: true });
    }
    if (path === "/api/v1/me") return send(200, { ...state.me, csrf: state.csrf });
    if (path === "/api/v1/tenants") return send(200, { tenants: state.tenants, super_admin: state.me.super_admin });

    const asked = { method: request.method!, parts: path.split("/").slice(3).map(decodeURIComponent), query: url.searchParams, body: input as any, headers: request.headers as Record<string, string | undefined>, send, refuse };
    const own = accountRoute(state, key, input);
    if (own) return reply(own);
    if (handle(state, books, asked)) return;
    const [, , , kind, id = "", rest = "", name = "", last = ""] = path.split("/").map(decodeURIComponent);
    if (kind === "tenants") return tenant(id, rest, name, last, url.searchParams, send, refuse, response);
    if (kind === "runs") return run(id, rest, name, last, url.searchParams, request.method!, gone.signal, send, refuse, response);
    if (kind === "jobs") return job(id, rest, send, refuse);
    if (kind === "attempts") return attempt(id, rest, name, url.searchParams, gone.signal, send, refuse);
    refuse(404, "not_found", "not found");
  });

  type Send = (status: number, body: unknown, headers?: Record<string, string>) => void;
  type Refuse = (status: number, code: string, message: string, details?: object) => void;

  function tenant(slug: string, what: string, name: string, last: string, query: URLSearchParams, send: Send, refuse: Refuse, response: ServerResponse) {
    const repos = state.repositories[slug];
    if (!repos) return refuse(404, "not_found", "not found");
    if (what === "objects") return void response.writeHead(200, { "content-disposition": "attachment" }).end("object bytes");
    if (!name) {
      const from = query.has("after") ? repos.findIndex((repo) => repo.id === query.get("after")) + 1 : 0;
      // Two to a page, so that every list here takes more than one.
      const page = repos.slice(from, from + 2);
      return send(200, { repos: page, next: page.length === 2 ? page[1]!.id : null });
    }
    if (last !== "runs" || !repos.some((repo) => repo.name === name)) return refuse(404, "not_found", "not found");
    const [ref, pr, sha] = [query.get("ref"), query.get("pr"), query.get("sha")];
    let runs = state.listed.filter(
      (each) =>
        each.repo === name &&
        (!ref || each.ref === `refs/heads/${ref}`) &&
        (!pr || each.pr === Number(pr)) &&
        (!sha || each.sha.startsWith(sha.toLowerCase())),
    );
    const before = query.get("before");
    if (before) runs = runs.slice(runs.findIndex((each) => each.id === before) + 1);
    const limit = Math.min(Number(query.get("limit") ?? 100), 20);
    const shown = runs.slice(0, limit);
    return send(200, { runs: shown.map(({ repo: _, ...each }) => each), next: runs.length > limit ? shown.at(-1)!.id : null });
  }

  async function run(id: string, what: string, name: string, last: string, query: URLSearchParams, method: string, gone: AbortSignal, send: Send, refuse: Refuse, response: ServerResponse) {
    const held = state.runs.get(id);
    if (!held) return refuse(404, "not_found", "not found");
    const finished = () => OUTCOMES.includes(held.run.state);
    const version = () => held.version.toString(16).padStart(16, "0");
    if (!what) return send(200, held.run);
    if (what === "wait") {
      const since = query.get("since");
      if (since === version() && !finished()) await changed(gone);
      return send(200, { version: version(), changed: since !== version(), finished: finished(), run: held.run });
    }
    if (what === "cancel" && method === "POST") {
      held.run.cancel_requested = true;
      bump(id);
      return send(200, { ok: true });
    }
    if (what === "pipeline") return send(200, state.pipelines.get(id) ?? { jobs: [] });
    const artifacts = state.artifacts.get(id) ?? [];
    if (what === "artifacts" && !name) {
      return send(200, { tenant: "acme", artifacts: artifacts.map(({ manifest: _, tenant: __, ...row }) => row) });
    }
    const artifact = artifacts.find((each) => each.id === name);
    if (!artifact) return refuse(404, "not_found", "not found");
    if (!last) return send(200, artifact);
    if (last === "preview") {
      return void response
        .writeHead(200, { "content-type": "application/octet-stream", "content-disposition": "attachment" })
        .end(`contents of ${query.get("path")}\n<testsuite tests="212" failures="1"/>\n`);
    }
    return void response.writeHead(200, { "content-disposition": "attachment" }).end("archive bytes");
  }

  function job(id: string, what: string, send: Send, refuse: Refuse) {
    for (const [runId, { run }] of state.runs) {
      const found = run.jobs.find((each) => each.id === id);
      if (!found) continue;
      if (what === "cancel") found.cancel_requested = true;
      else {
        const now = Date.now();
        const attempt = found.attempt!.replace(/.{4}$/, String(++found.fence).padStart(4, "0"));
        Object.assign(found, { state: "running", terminal: false, attempt, log_state: "pending", failure_class: null });
        found.timestamps = { queued_ms: now, leased_ms: now, preparing_ms: now, running_ms: now, finalizing_ms: null, terminal_ms: null };
        run.state = "active";
      }
      bump(runId);
      return send(200, { ok: true });
    }
    refuse(404, "not_found", "not found");
  }

  async function attempt(id: string, what: string, name: string, query: URLSearchParams, gone: AbortSignal, send: Send, refuse: Refuse) {
    if (what === "steps") return send(200, state.steps.get(id) ?? { attempt: id, present: false });
    if (what === "summary") return send(200, state.caches.get(id) ?? { attempt: id, present: false });
    if (what === "failure") {
      const failure = state.failures.get(id);
      return failure ? send(200, failure) : refuse(404, "not_found", "not found");
    }
    const log = state.logs.get(id);
    if (what !== "logs" || !log) return refuse(404, "not_found", "not found");
    if (name === "search") return send(200, search(log, id, query));
    let found = page(log, id, query);
    if (query.get("wait") && !found.frames.length && !found.complete && log instanceof GrowingLog) {
      await log.changed(25_000, gone);
      found = page(log, id, query);
    }
    send(200, found);
  }

  function changed(gone: AbortSignal): Promise<void> {
    return new Promise((resolve) => {
      const timer = setTimeout(resolve, 25_000);
      waiting.add(() => {
        clearTimeout(timer);
        resolve();
      });
      gone.addEventListener("abort", () => resolve(), { once: true });
    });
  }

  function bump(id: string) {
    state.runs.get(id)!.version++;
    wake();
  }

  function control(what: string, input: any, send: Send) {
    if (what === "reset") {
      state = world();
      books = office();
      breaks = [];
      seen = [];
      wake();
    } else if (what === "break") breaks.push({ times: 1, status: 500, ...input });
    else if (what === "mend") breaks = [];
    else if (what === "session") Object.assign(state, input);
    else if (what === "me") Object.assign(state.me, input);
    else if (what === "account") Object.assign(state.account, input);
    else if (what === "seen") return send(200, seen);
    else if (what === "office") arrange(state, books, input);
    else if (what === "changes") return send(200, books.changes);
    else if (what === "empty") {
      state.listed = [];
      if (input.repositories) state.repositories = Object.fromEntries(Object.keys(state.repositories).map((slug) => [slug, []]));
    } else if (what === "log") {
      const log = (state.logs.get(input.attempt) as GrowingLog | undefined) ?? new GrowingLog();
      state.logs.set(input.attempt, log);
      for (const text of input.lines ?? []) log.add(input.step ?? 1, `${text}\n`);
      if (input.finish) log.finish();
    } else if (what === "settle") {
      const { run } = state.runs.get(input.run)!;
      for (const [name, outcome] of Object.entries(input.jobs) as [string, JobState][]) {
        const job = run.jobs.find((each) => each.name === name)!;
        Object.assign(job, { state: outcome, terminal: true, log_state: job.attempt ? "complete" : null });
        job.timestamps.terminal_ms = Date.now();
        if (input.artifacts) state.artifacts.set(input.run, world().artifacts.get(world().listed[2]!.id)!);
      }
      if (input.state) run.state = input.state as RunState;
      bump(input.run);
    } else return send(404, { code: "not_found", message: what });
    send(200, { ok: true });
  }

  return { server, world: () => state };
}

async function body(request: IncomingMessage): Promise<unknown> {
  let text = "";
  for await (const chunk of request) text += chunk;
  // A secret's value comes as it is.
  if (request.headers["content-type"] === "application/octet-stream") return { raw: text };
  return text ? JSON.parse(text) : {};
}
