/**
 * A controller that serves `world()` over the real API's paths, and fails on request: `POST /__fake/...` changes the
 * world or breaks an endpoint, which is how a test makes happen what a healthy controller never does.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { Approvals, JobState, RunState, StepOutcome } from "../../src/api/types.ts";
import { accountRoute, type Answer, publicRoute } from "./account.ts";
import { again, FAILED, type HeldRun, LIVE, runId, type World, world } from "./data.ts";
import { GrowingLog, page, search, stretch } from "./log.ts";
import { arrange, handle, office } from "./office.ts";
import { read, row, summariesOf, whole } from "./reads.ts";
import { addPast } from "./history.ts";
import { dispatch, start } from "./start.ts";
import { ninety } from "./ninety.ts";
import { type Ugly, uglify } from "./ugly.ts";

const SESSION = "__Host-sentinel_session";
const OUTCOMES = ["passed", "allowed_failure", "failed", "infra_failed", "timed_out", "canceled", "skipped"];
const RUN_STATES = ["pending", "active", ...OUTCOMES];

type Emit = (event: string, data: unknown, id?: string | number) => Promise<void>;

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

/** `ugly`: begins with the ugly world, and goes back to it on `reset`. */
export function fakeController({ ugly }: { ugly?: Ugly } = {}): Fake {
  let state = world();
  let books = office();
  if (ugly) uglify(state, books, ugly);
  let breaks: Break[] = [];
  /** Answers that take their time. */
  let slows: { match: string; ms: number }[] = [];
  let seen: string[] = [];
  let waiting = new Set<() => void>();
  const streams = new Set<{ response: ServerResponse; emit: Emit }>();

  /** By topic, and by organization and topic, the change that touched it last. The count goes on over a reset, so that no position comes twice. */
  const TOPICS = ["runs", "queue", "workers", "repositories"];
  const touched = new Map<string, number>();
  let change = 1;
  const position = () => change.toString(16).padStart(16, "0");
  const touch = (...topics: string[]) => {
    change++;
    for (const topic of topics.length ? topics : TOPICS) touched.set(topic, change);
    wake();
  };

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

    const slow = slows.find((each) => request.url!.includes(each.match));
    if (slow) await new Promise((resolve) => setTimeout(resolve, slow.ms));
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
    if (path === "/api/v1/me") return send(200, { ...state.me, csrf: state.csrf, changes: position() });
    if (path === "/api/v1/tenants") return send(200, { tenants: state.tenants, super_admin: state.me.super_admin });

    const asked = { method: request.method!, parts: path.split("/").slice(3).map(decodeURIComponent), query: url.searchParams, body: input as any, headers: request.headers as Record<string, string | undefined>, send, refuse };
    const [area, slug = "", repos, repository = "", what] = asked.parts;
    const held = area === "tenants" && repos === "repos" ? state.repositories[slug]?.find(({ name }) => name === repository) : undefined;
    if (held && (what === "start" || (what === "runs" && request.method === "POST"))) {
      if (state.tenants.find((tenant) => tenant.slug === slug)?.role === "reader") return refuse(403, "forbidden", "not permitted");
      const { status, body, code, message, details } = what === "start" ? start(url.searchParams.get("branch")) : dispatch(state, held.id, input as any);
      if (status >= 400) return refuse(status, code!, message!, details);
      if (what === "runs") touch();
      return send(status, body);
    }
    const own = accountRoute(state, key, input);
    if (own) return reply(own);
    if (path === "/api/v1/approvals") return send(200, unanswered(url.searchParams));
    if (read(state, books, asked)) return void (request.method === "GET" || touch());
    if (handle(state, books, asked)) return void (request.method === "GET" || touch("workers", "repositories"));
    const [, , , kind, id = "", rest = "", name = "", last = ""] = path.split("/").map(decodeURIComponent);
    if (path === "/api/v1/events") return events(url.searchParams, request, gone.signal, refuse, response);
    if (kind === "tenants") return tenant(id, rest, name, last, url.searchParams, send, refuse, response);
    if (kind === "runs" && !id) return feed(state.repositories, url.searchParams, send, refuse);
    if (kind === "runs") return run(id, rest, name, last, url.searchParams, request, gone.signal, send, refuse, response);
    if (kind === "jobs") return job(id, rest, input as any, send, refuse);
    if (kind === "attempts") return attempt(id, rest, name, url.searchParams, request, gone.signal, send, refuse, response);
    refuse(404, "not_found", "not found");
  });

  type Send = (status: number, body: unknown, headers?: Record<string, string>) => void;
  type Refuse = (status: number, code: string, message: string, details?: object) => void;

  /** Not in the controller yet: the contract stands in the interface's requests to it. */
  function events(query: URLSearchParams, request: IncomingMessage, gone: AbortSignal, refuse: Refuse, response: ServerResponse) {
    if (query.has("tenant") && !state.repositories[query.get("tenant")!]) return refuse(404, "not_found", "not found");
    const last = request.headers["last-event-id"] as string | undefined;
    let at = last ? (last === position() ? change : 0) : change;
    let begun = false;
    return stream(response, gone, async (emit) => {
      if (!begun) await emit("status", { state: "live" });
      begun = true;
      const heard = ["", ...(query.has("tenant") ? [query.get("tenant")] : Object.keys(state.repositories)).map((slug) => `${slug} `)];
      const of = at === 0 ? TOPICS : TOPICS.filter((topic) => heard.some((whose) => (touched.get(whose + topic) ?? 0) > at));
      at = change;
      if (of.length) await emit("changed", { of }, position());
      return false;
    });
  }

  function tenant(slug: string, what: string, name: string, last: string, query: URLSearchParams, send: Send, refuse: Refuse, response: ServerResponse) {
    const repos = state.repositories[slug];
    if (!repos) return refuse(404, "not_found", "not found");
    if (what === "objects") return void response.writeHead(200, { "content-disposition": "attachment" }).end("object bytes");
    if (!name) {
      const from = query.has("after") ? repos.findIndex((repo) => repo.id === query.get("after")) + 1 : 0;
      // Two to a page, so that every list here takes more than one.
      const size = repos.length > 10 ? 50 : 2;
      const page = repos.slice(from, from + size);
      return send(200, { repos: page, next: page.length === size ? page.at(-1)!.id : null });
    }
    if (last !== "runs" || !repos.some((repo) => repo.name === name)) return refuse(404, "not_found", "not found");
    const [ref, pr, sha] = [query.get("ref"), query.get("pr"), query.get("sha")];
    runs(query, send, refuse, (each) =>
      each.repository.tenant === slug &&
      each.repository.name === name &&
      (!ref || each.ref === `refs/heads/${ref}`) &&
      (!pr || each.pr === Number(pr)) &&
      (!sha || each.sha.startsWith(sha.toLowerCase())),
    );
  }

  function feed(mine: World["repositories"], query: URLSearchParams, send: Send, refuse: Refuse) {
    const [repository, wanted, branch, pipeline, event, author, pr, number] = ["repository", "state", "branch", "pipeline", "event", "author", "pr", "number"].map((name) => query.get(name));
    const may = (tenant: string, name: string) => mine[tenant]?.some((repo) => repo.name === name) ?? false;
    if (repository) {
      const [tenant = "", name] = repository.split("/");
      if (!name) return refuse(400, "invalid_request", "repository must be organization/name");
      if (!may(tenant, name)) return refuse(404, "not_found", "not found");
    }
    if (wanted && !RUN_STATES.includes(wanted)) return refuse(400, "invalid_request", "unknown state");
    const own = query.get("mine") === "1";
    const one = query.get("tenant");
    if (one && !mine[one]) return refuse(404, "not_found", "not found");
    if ([own, branch, pr, number].filter(Boolean).length > 1) return refuse(400, "invalid_request", "branch, mine, pr and number are exclusive");
    runs(query, send, refuse, (each) =>
      may(each.repository.tenant, each.repository.name) &&
      (!one || each.repository.tenant === one) &&
      (!repository || `${each.repository.tenant}/${each.repository.name}` === repository) &&
      (!wanted || each.state === wanted) &&
      (!pr || each.pr === Number(pr)) &&
      (!number || each.number === Number(number)) &&
      (!pipeline || each.pipeline === pipeline) &&
      (!event || each.trigger === event) &&
      (!author || each.author === author) &&
      (!own || each.author === "Dana Okafor" || each.actor?.user_id === state.me.user) &&
      (!branch || each.ref === (branch.startsWith("refs/") ? branch : `refs/heads/${branch}`)),
    );
  }

  /** A page of runs, newest first. The cursor holds the last one's time and id, as the real one does. */
  function runs(query: URLSearchParams, send: Send, refuse: Refuse, wanted: (run: HeldRun) => boolean) {
    const after = query.get("after")?.match(/^(\d+)\.(run_[\w-]+)$/);
    if (query.has("after") && !after) return refuse(400, "invalid_cursor", "malformed cursor");
    const include = query.get("include")?.split(",") ?? [];
    if (include.some((part) => part !== "jobs" && part !== "failure")) return refuse(400, "invalid_request", "include takes jobs and failure");
    const found = [...state.runs.values()]
      .map(({ run }) => run)
      .filter((each) => wanted(each) && (!after || each.created_ms < Number(after[1]) || (each.created_ms === Number(after[1]) && each.id < after[2]!)))
      .sort((a, b) => b.created_ms - a.created_ms || (a.id < b.id ? 1 : -1));
    // Fewer to a page than asked for, so that paging is seen.
    const limit = Number(query.get("limit") ?? 100);
    const shown = found.slice(0, query.has("repository") && limit >= 100 ? limit : Math.min(limit, 20));
    const last = shown.at(-1);
    send(200, {
      runs: shown.map((run) => row(state, run, include)),
      next: found.length > shown.length ? `${last!.created_ms}.${last!.id}` : null,
    });
  }

  /** Answers with an event stream. `look` sends what is new and says whether that was the end. */
  async function stream(response: ServerResponse, gone: AbortSignal, look: (emit: Emit) => Promise<boolean>) {
    response.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store", "x-accel-buffering": "no" });
    const emit: Emit = async (event, data, id) => {
      const room = response.write(`event: ${event}\n${id === undefined ? "" : `id: ${id}\n`}data: ${JSON.stringify(data)}\n\n`);
      if (!room && !gone.aborted) await new Promise<void>((resolve) => (response.once("drain", resolve), gone.addEventListener("abort", () => resolve(), { once: true })));
    };
    const open = { response, emit };
    streams.add(open);
    while (!gone.aborted) {
      // Before looking, so that nothing falls between the look and the wait.
      const next = changed(gone);
      if (!state.signedIn) {
        await emit("refused", refusal("unauthenticated", "the credential of this stream no longer stands; sign in again"));
        break;
      }
      if (await look(emit)) break;
      await next;
      response.write(":\n\n");
    }
    streams.delete(open);
    response.end();
  }

  const refusal = (code: string, message: string) => ({ schema: "sentinel.error/1", code, message, retryable: false });
  const resumed = (request: IncomingMessage, query: URLSearchParams, name: string) => (request.headers["last-event-id"] as string | undefined) || query.get(name);

  async function run(id: string, what: string, name: string, last: string, query: URLSearchParams, request: IncomingMessage, gone: AbortSignal, send: Send, refuse: Refuse, response: ServerResponse) {
    const held = state.runs.get(id);
    if (!held) return refuse(404, "not_found", "not found");
    const { method } = request;
    const finished = () => OUTCOMES.includes(held.run.state);
    const version = () => held.version.toString(16).padStart(16, "0");
    if (!what) return send(200, whole(state, books, held.run));
    // The interface asks for this once and then follows the events, so it never waits here.
    if (what === "wait") return send(200, { version: version(), changed: true, finished: finished(), run: whole(state, books, held.run) });
    if (what === "events") {
      let sent = resumed(request, query, "since");
      let begun = false;
      return stream(response, gone, async (emit) => {
        if (!begun) await emit("status", { state: "live" });
        begun = true;
        const event = { version: version(), finished: finished(), run: whole(state, books, held.run) };
        if (!event.finished && event.version === sent) return false;
        sent = event.version;
        await emit(event.finished ? "finished" : "run", event, event.version);
        return event.finished;
      });
    }
    if (what === "cancel" && method === "POST") {
      held.run.cancel_requested = true;
      bump(id);
      return send(200, { ok: true });
    }
    if (what === "pipeline") return send(200, state.pipelines.get(id) ?? { jobs: [] });
    const artifacts = state.artifacts.get(id) ?? [];
    if (what === "artifacts" && !name) {
      return send(200, { tenant: held.run.repository.tenant, artifacts: artifacts.map(({ manifest: _, tenant: __, ...row }) => row) });
    }
    if (what === "summaries") return send(200, summariesOf(held.run, query.get("job")));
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

  function unanswered(query: URLSearchParams): Approvals {
    const mine = (run: HeldRun) => (!query.has("run") || query.get("run") === run.id) && (!query.has("tenant") || query.get("tenant") === run.repository.tenant);
    return {
      approvals: [...state.runs.values()].flatMap(({ run }) =>
        run.jobs.flatMap(({ id, name, approval }) =>
          state.answers && mine(run) && approval?.state === "waiting"
            ? [{ job: { id, name }, run: { id: run.id, number: run.number }, repository: run.repository, ask: approval.ask, asked_ms: approval.asked_ms!, expires_ms: approval.expires_ms!, ...(query.has("run") ? state.stakes : {}) }]
            : [],
        ),
      ),
    };
  }

  function job(id: string, what: string, input: { asked_ms?: number; reason?: string }, send: Send, refuse: Refuse) {
    for (const [runId, { run }] of state.runs) {
      const found = run.jobs.find((each) => each.id === id);
      if (!found) continue;
      if (what === "approve" || what === "refuse") {
        if (!state.answers) return refuse(403, "forbidden", "an administrator of the organization has to answer this", { reason: "not_an_admin" });
        if (found.approval?.state !== "waiting") return refuse(409, "conflict", "the job does not wait for an approval", { reason: "not_waiting" });
        if (input.asked_ms !== found.approval.asked_ms) return refuse(409, "conflict", "the job has asked again since then; look at the run once more and answer that", { reason: "not_waiting" });
        const now = Date.now();
        const approved = what === "approve";
        Object.assign(found.approval, { state: approved ? "approved" : "refused", expires_ms: null, answered_ms: now, answered_by: { user_id: state.me.user, display_name: state.me.display_name }, reason: input.reason ?? null });
        Object.assign(found, approved ? { state: "queued" } : { state: "canceled", terminal: true });
        found.timestamps[approved ? "queued_ms" : "terminal_ms"] = now;
        if (run.jobs.every(({ terminal }) => terminal)) run.state = "canceled";
        bump(runId);
        return send(200, { job: id, state: found.state });
      }
      if (what === "cancel") found.cancel_requested = true;
      else {
        const now = Date.now();
        again(found, { user_id: state.me.user, display_name: state.me.display_name });
        const attempt = found.attempt!.replace(/.{4}$/, String(found.fence).padStart(4, "0"));
        Object.assign(found, { state: "running", terminal: false, attempt, log_state: "pending", failure_class: null });
        found.timestamps = { queued_ms: now, leased_ms: now, preparing_ms: now, running_ms: now, finalizing_ms: null, terminal_ms: null };
        // A finished run begins a new round.
        if (OUTCOMES.includes(run.state)) run.queued_ms = now;
        run.state = "active";
      }
      bump(runId);
      return send(200, { ok: true });
    }
    refuse(404, "not_found", "not found");
  }

  async function attempt(id: string, what: string, name: string, query: URLSearchParams, request: IncomingMessage, gone: AbortSignal, send: Send, refuse: Refuse, response: ServerResponse) {
    if (what === "steps") return send(200, state.steps.get(id) ?? { attempt: id, present: false });
    if (what === "summary") return send(200, state.caches.get(id) ?? { attempt: id, present: false });
    if (what === "failure") {
      const failure = state.failures.get(id);
      return failure ? send(200, failure) : refuse(404, "not_found", "not found");
    }
    if (what === "logs" && name === "stream") {
      const going = [...state.runs.values()].some(({ run }) => run.jobs.some((job) => job.attempt === id && !job.terminal));
      if (!going && !state.logs.has(id)) return refuse(404, "not_found", "this attempt left no log");
      let at = Number(resumed(request, query, "after") ?? 0);
      let said = "";
      return stream(response, gone, async (emit) => {
        const say = async (state: string) => {
          if (said !== state) await emit("status", { state });
          said = state;
        };
        const log = state.logs.get(id);
        if (log?.expired_ms) {
          await emit("complete", { attempt: id, gaps: [], expired_ms: log.expired_ms });
          return true;
        }
        await say(log?.last() ? "live" : "waiting");
        if (!log) return false;
        for (let next; !gone.aborted && (next = stretch(log, at)); at = next.last) {
          const { last, ...event } = next;
          await emit("frames", event, last);
        }
        if (log.complete) await emit("complete", { attempt: id, gaps: log.gaps });
        else if (log.overdue) await say("overdue");
        return log.complete;
      });
    }
    const log = state.logs.get(id);
    if (what !== "logs" || !log) return refuse(404, "not_found", "not found");
    send(200, name === "search" ? search(log, id, query) : page(log, id, query));
  }

  /** Something may have changed, or it is time for a sign of life. */
  function changed(gone: AbortSignal): Promise<void> {
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer);
        waiting.delete(done);
        resolve();
      };
      const timer = setTimeout(done, 10_000);
      waiting.add(done);
      gone.addEventListener("abort", done, { once: true });
    });
  }

  /** Only whoever follows its organization hears of it. */
  function bump(id: string) {
    const held = state.runs.get(id)!;
    held.version++;
    touch(...TOPICS.map((topic) => `${held.run.repository.tenant} ${topic}`));
  }

  /** Breaks every open stream, as a restarted proxy or a lost network does. */
  function cut() {
    for (const { response } of streams) response.destroy();
  }

  function control(what: string, input: any, send: Send) {
    if (what === "reset") {
      state = world();
      books = office();
      if (ugly) uglify(state, books, ugly);
      breaks = [];
      slows = [];
      seen = [];
      touch();
      cut();
    } else if (what === "ugly") {
      uglify(state, books, input);
      touch();
    } else if (what === "ninety") {
      ninety(state, books, input);
      touch();
    } else if (what === "approval") {
      // The last job of the live run asks. `rests`: everything before it has passed.
      const { run } = state.runs.get(LIVE)!;
      const now = Date.now();
      const asking = run.jobs.at(-1)!;
      asking.approval = { state: "waiting", ask: input.ask ?? "Deploy to production?", by: input.by ?? "admins", not_author: input.not_author ?? false, author_unknown: input.author_unknown ?? false, asked_ms: now - 4 * 60_000, asked_again: false, expires_ms: now + 7 * 86_400_000, answered_ms: null, reason: null };
      if (input.rests) {
        for (const job of run.jobs.filter((job) => job !== asking && !job.terminal)) Object.assign(job, { state: "passed", terminal: true, log_state: "complete", timestamps: { ...job.timestamps, running_ms: job.timestamps.leased_ms, finalizing_ms: now, terminal_ms: now } });
      }
      state.answers = input.may ?? true;
      state.stakes = { secrets: input.secrets ?? [], inputs: input.inputs ?? [] };
      touch();
    } else if (what === "history") {
      addPast(state, input);
      touch();
    } else if (what === "usual") {
      // Its usual time, and the tenth on top that is still no news, end so many milliseconds from now.
      const { run } = state.runs.get(input.run)!;
      state.usual.set(run.id, { run: (Date.now() + input.passed_in_ms - (run.queued_ms ?? run.created_ms)) / 1.1, jobs: {} });
    } else if (what === "change") touch(...(input.of ?? []));
    else if (what === "cut") cut();
    else if (what === "stop") {
      // As a controller that shuts down says goodbye.
      for (const { response, emit } of streams) void emit("status", { state: "stopping" }).then(() => response.end());
    } else if (what === "revoke") {
      for (const { response, emit } of streams) void emit("refused", refusal("not_found", "not found")).then(() => response.end());
    } else if (what === "caches") state.caches.set(input.attempt, { attempt: input.attempt, present: true, image_present: true, caches: input.caches });
    else if (what === "slow") slows.push(input);
    else if (what === "break") breaks.push({ times: 1, status: 500, ...input });
    else if (what === "mend") breaks = [];
    else if (what === "session") {
      Object.assign(state, input);
      wake();
    }
    else if (what === "me") Object.assign(state.me, input);
    else if (what === "account") Object.assign(state.account, input);
    else if (what === "unstarted") {
      // A push that no run came of.
      state.unstarted.set(input.id, { event: "push", ref: "refs/heads/main", subject: null, reason: null, detail: null, received_ms: Date.now(), next_attempt_ms: null, ...input.of });
      touch();
    } else if (what === "services") {
      // The first job of the run had containers beside it, of which `ended` did not last. The log is what the worker makes of it.
      const [job] = state.runs.get(input.run)!.run.jobs;
      const steps = state.steps.get(job!.attempt!)!;
      const planned = state.pipelines.get(input.run)!.jobs.find(({ name }) => name === job!.name)!;
      planned.services = input.names.map((name: string) => ({ name }));
      const failed = job!.state !== "passed";
      if (steps.present) steps.services_ended = input.ended;
      const log = new GrowingLog().add(0, "Lockfile is up to date\n").add(1, failed ? "migrating\nError: could not connect to the database\n" : "migrating\nall is well\n");
      for (const name of input.names) {
        const early = input.ended.includes(name);
        if (failed || early) log.add(failed ? 1 : 2, `--- service ${name}: ${early ? "ended with 137" : "running"}\n${Array.from({ length: 49 }, (_, i) => `${name} LOG:  checkpoint ${i} complete: wrote ${"9".repeat(i * 7)} buffers\n`).join("")}`, "stderr");
      }
      state.logs.set(job!.attempt!, log.finish());
      if (failed) state.reasons.set(job!.attempt!, { attempt: job!.attempt!, kind: "output", step: { index: 1, id: "test", outcome: "failed", exit_code: 1, signal: null }, message: null, test: null, path: null, line: null, values: [], log_seq: 2, log_line: 3, end_line: 3, hint: null, group: "services" });
      touch();
    } else if (what === "trouble") {
      // The first job of the run could not begin, and says why.
      const { run } = state.runs.get(input.run)!;
      const [job] = run.jobs;
      Object.assign(job!, { failure_class: "preparation" }, input.state ? { state: input.state, failure_class: "command_failed" } : null);
      if (input.state) run.state = input.state;
      state.reasons.set(job!.attempt!, { attempt: job!.attempt!, kind: "message", step: null, message: input.message, test: null, path: null, line: null, values: [], log_seq: null, log_line: null, end_line: null, hint: null, group: "trouble" });
      touch();
    } else if (what === "calm") {
      // Nothing failed, everything has a machine, and nothing runs.
      for (const [id, { run }] of state.runs) if (run.state !== "passed") state.runs.delete(id);
      books.queue = Object.fromEntries(Object.keys(books.queue).map((slug) => [slug, { jobs: [], total: 0, paused: null }]));
      books.workers = books.workers.filter((worker) => worker.connected);
      touch();
    } else if (what === "seen") return send(200, seen);
    else if (what === "office") {
      arrange(state, books, input);
      touch();
    }
    else if (what === "changes") return send(200, books.changes);
    else if (what === "empty") {
      state.runs.clear();
      // The repositories and the number of workers that stay.
      if (input.repositories) state.repositories = Object.fromEntries(Object.entries(state.repositories).map(([slug, names]) => [slug, names.filter(({ name }) => input.repositories.includes(name))]));
      if (input.workers !== undefined) books.workers = books.workers.slice(0, input.workers);
      books.queue = Object.fromEntries(Object.keys(books.queue).map((slug) => [slug, { jobs: [], total: 0, paused: null }]));
      touch();
    } else if (what === "arrive") {
      // As many new runs like one that passed.
      const like = [...state.runs.values()].find(({ run }) => run.state === "passed")!;
      for (let i = 0; i < input.runs; i++) {
        const id = runId(700 + state.runs.size);
        const now = Date.now();
        state.runs.set(id, { ...like, run: { ...like.run, id, number: 1000 + state.runs.size, created_ms: now, queued_ms: now } });
      }
      touch();
    } else if (what === "log") {
      const log = (state.logs.get(input.attempt) as GrowingLog | undefined) ?? new GrowingLog();
      state.logs.set(input.attempt, log);
      for (const text of input.lines ?? []) log.add(input.step ?? 1, `${text}\n`);
      if (input.lose) log.lose(input.lose);
      if (input.finish) log.finish();
      wake();
    } else if (what === "lose") {
      // The machines failed so often before the attempt there is now; `message` is what the newest fault said, in the worker's words.
      const job = state.runs.get(input.run)!.run.jobs.find((each) => each.name === input.job)!;
      const { length } = input.attempts;
      const earlier = input.attempts.map((attempt: string, i: number) => ({ attempt, number: length - i, state: "infra_failed", failure_class: input.message ? "preparation" : "worker_lost", ...(input.message && i === 0 ? { failure: { attempt, kind: "message", step: null, message: input.message, test: null, path: null, line: null, values: [], log_seq: null, log_line: null, end_line: null, hint: null, group: "lost" } } : {}), started_ms: job.timestamps.queued_ms! - (i + 2) * 60_000, finished_ms: job.timestamps.queued_ms! - (i + 1) * 60_000 }));
      Object.assign(job, { earlier, fence: length + 1, attempt_number: (input.of ?? length) + 1, started_by: undefined });
      bump(input.run);
    } else if (what === "settle") {
      const { run } = state.runs.get(input.run)!;
      for (const [name, outcome] of Object.entries(input.jobs) as [string, JobState][]) {
        const job = run.jobs.find((each) => each.name === name)!;
        Object.assign(job, { state: outcome, terminal: true, log_state: job.attempt ? "complete" : null });
        if (outcome === "allowed_failure" && job.attempt) {
          const how = (input.how ?? "failed") as StepOutcome;
          const told = state.steps.get(job.attempt);
          for (const step of told?.present ? told.steps : []) if (step.outcome === "failed") Object.assign(step, { outcome, allowed: how });
          Object.assign(state.reasons.get(job.attempt)!.step!, { outcome: how });
          job.failure_class = null;
        }
        job.timestamps.terminal_ms ??= Date.now();
        if (input.artifacts) state.artifacts.set(input.run, world().artifacts.get(FAILED)!);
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
