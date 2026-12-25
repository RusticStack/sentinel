/**
 * Live updates of a run and of a log.
 *
 * The rest of the interface sees two async generators. Asking for the next value is what makes the next request, so a
 * reader that falls behind slows the source down instead of filling a buffer, and the position it passes in is the
 * resume token: after any disconnect nothing is repeated and nothing is lost. Today they read the controller's
 * long-poll endpoints; a server-sent event stream can replace `poll` below without a change to any caller.
 */
import { get } from "./browser.ts";
import { type Fault, type Loaded, UNREACHABLE } from "./loaded.ts";
import type { AttemptId, LogPage, RunId, RunSnapshot } from "./types.ts";

/** `busy`: the controller asked to wait. `offline`: it did not answer. Both recover on their own. */
export type Link = "live" | "busy" | "offline";

/** The controller will not serve this reader, however often it asks. */
export class Refused extends Error {
  fault: Fault;
  constructor(fault: Fault) {
    super(fault.message);
    this.fault = fault;
  }
}

export interface LiveOptions {
  signal: AbortSignal;
  onLink?: (link: Link) => void;
}

/** Each new version of a run after `since`, ending with the finished one. */
export async function* runChanges(id: RunId, since: string, options: LiveOptions): AsyncGenerator<RunSnapshot> {
  for (let version = since; ; ) {
    const next = await poll<RunSnapshot>(`/api/v1/runs/${id}/wait?since=${version}`, options);
    version = next.version;
    if (next.changed || next.finished) yield next;
    if (next.finished) return;
  }
}

export const LOG_PAGE_FRAMES = 500;

export interface LogOptions extends LiveOptions {
  /** The attempt still runs. Until its first output the controller has no log and answers "not found": ask again. */
  unbegun?: boolean;
}

/** Pages of a log after frame `after`, waiting for output at the end of an unfinished one and ending with the last. */
export async function* logPages(attempt: AttemptId, after: number, options: LogOptions): AsyncGenerator<LogPage> {
  let { unbegun } = options;
  for (let at = after; ; ) {
    await visible(options.signal);
    let page: LogPage;
    try {
      page = await poll(`/api/v1/attempts/${attempt}/logs?after=${at}&limit=${LOG_PAGE_FRAMES}&wait=1`, options);
    } catch (error) {
      if (!(unbegun && error instanceof Refused && error.fault.status === 404)) throw error;
      await pause(1500 + 1000 * Math.random(), options.signal);
      continue;
    }
    unbegun = false;
    at = Math.max(at, page.next_after ?? 0, page.frames.at(-1)?.seq ?? 0);
    const last = page.complete && page.next_after === null;
    if (page.frames.length || last) yield page;
    if (last) return;
  }
}

/** The controller answers a parked read within 25 s; a connection silent for longer than this is dead. */
const SILENCE_MS = 40_000;

/** Retries until an answer, a refusal or an abort. */
async function poll<T>(path: string, { signal, onLink }: LiveOptions): Promise<T> {
  for (let failures = 0; ; failures++) {
    // A long poll that is accepted stays open without a word, so a second without a refusal counts as recovered.
    const recovered = failures ? setTimeout(() => onLink?.("live"), 1000) : undefined;
    let result: Loaded<T>;
    try {
      result = await get<T>(path, AbortSignal.any([signal, AbortSignal.timeout(SILENCE_MS)]));
    } catch {
      signal.throwIfAborted();
      result = { ok: false, error: UNREACHABLE };
    } finally {
      clearTimeout(recovered);
    }
    if (result.ok) {
      onLink?.("live");
      return result.value;
    }
    const { status } = result.error;
    if (status !== 0 && status !== 429 && status < 500) throw new Refused(result.error);
    onLink?.(status === 429 ? "busy" : "offline");
    await pause(retryDelay(result.error, failures, Math.random()), signal);
  }
}

/** Milliseconds before the next try. A wait the controller names is kept and only spread out; others grow. */
export function retryDelay(fault: Fault, failures: number, random: number): number {
  const jitter = 0.8 + 0.4 * random;
  const wish = fault.retry_after_ms;
  const base = wish === undefined ? 500 * 2 ** Math.min(failures, 5) : Math.max(wish, 250);
  return Math.min(Math.round(base * jitter), 15_000);
}

export function pause(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const stop = () => {
      clearTimeout(timer);
      reject(signal.reason);
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", stop);
      resolve();
    }, ms);
    if (signal.aborted) stop();
    else signal.addEventListener("abort", stop, { once: true });
  });
}

/** A hidden tab gives its place in the controller's small set of waiting readers to someone who is looking. */
function visible(signal: AbortSignal): Promise<void> {
  if (document.visibilityState !== "hidden") return Promise.resolve();
  return new Promise((resolve, reject) => {
    const settle = () => {
      if (document.visibilityState === "hidden" && !signal.aborted) return;
      document.removeEventListener("visibilitychange", settle);
      signal.removeEventListener("abort", settle);
      if (signal.aborted) reject(signal.reason);
      else resolve();
    };
    document.addEventListener("visibilitychange", settle);
    signal.addEventListener("abort", settle);
  });
}
