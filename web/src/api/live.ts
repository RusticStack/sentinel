/**
 * Live updates of a run, of a log and of everything else a reader may see, over the controller's event streams.
 *
 * The rest of the interface sees two async generators. Asking for the next value is what reads on, so a reader that
 * falls behind slows the controller down instead of filling a buffer. The position passed in is the resume token:
 * whatever happens to a connection, nothing is repeated and nothing is lost.
 *
 * Not `EventSource`: it hides why a request was refused and shows neither a refusal's status nor the heartbeats.
 */
import { type Fault, faultOf, UNREACHABLE } from "./loaded.ts";
import type { AttemptId, CompleteEvent, FramesEvent, LogFrame, RunEvent, RunId, StatusEvent } from "./types.ts";

/**
 * How the source of the updates is doing. `busy`: the controller asked to wait. `offline`: it does not answer. Both
 * recover on their own. `waiting`: the log has not begun. `overdue`: the attempt is over and its log has no end,
 * because its worker is gone; the rest comes if the worker returns.
 */
export type Link = "live" | "waiting" | "overdue" | "busy" | "offline";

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

/**
 * Each new state of a run after version `since`, ending with the finished one. States in between may be missing: the
 * newest is what counts. A hidden tab keeps its stream, because its title says how the run is doing.
 */
export async function* runChanges(id: RunId, since: string, options: LiveOptions): AsyncGenerator<RunEvent> {
  for await (const { name, data } of follow(`/api/v1/runs/${id}/events`, since, options, false)) {
    if (name !== "run" && name !== "finished") continue;
    yield JSON.parse(data) as RunEvent;
    if (name === "finished") return;
  }
}

/** What the pages about work are made of. */
export type Topic = "runs" | "queue" | "workers" | "repositories";

/**
 * What changed after `position`, for one organization or all of the reader's. Without a position it begins with the
 * next change. A hidden tab lets go, and hears about everything at once when it is seen again.
 */
export async function* changes(tenant: string | null, position: string | null, options: LiveOptions): AsyncGenerator<Topic[]> {
  for await (const { name, data } of follow(`/api/v1/events${tenant ? `?tenant=${encodeURIComponent(tenant)}` : ""}`, position ?? "", options, true)) {
    if (name === "changed") yield (JSON.parse(data) as { of: Topic[] }).of;
  }
}

/** A stretch of a log. */
export interface LogChunk {
  frames: LogFrame[];
  /** The line of the whole log, from 1, on which the first frame starts; null without frames. */
  first_line: number | null;
  /** Frames that were never stored: the ones passed over here or, once `complete`, all of them. */
  gaps: [number, number][];
  /** Nothing follows. */
  complete: boolean;
  /** When retention removed the log. */
  expired_ms?: number;
}

/** The log after frame `after`, as it is written, ending with a `complete` chunk. A hidden tab lets go until it is seen. */
export async function* logChunks(attempt: AttemptId, after: number, options: LiveOptions): AsyncGenerator<LogChunk> {
  for await (const { name, data } of follow(`/api/v1/attempts/${attempt}/logs/stream`, String(after), options, true)) {
    if (name === "frames") yield { ...(JSON.parse(data) as FramesEvent), complete: false };
    else if (name === "complete") {
      const { gaps, expired_ms } = JSON.parse(data) as CompleteEvent;
      yield { frames: [], first_line: null, gaps, complete: true, expired_ms };
      return;
    }
  }
}

export interface ServerEvent {
  name: string;
  id: string | null;
  data: string;
}

/** The controller sends something at least every 15 s; a connection silent for longer than this is dead. */
const SILENCE_MS = 40_000;
/** Looking at another tab for a moment is not worth a new connection. */
const HIDDEN_MS = 5_000;
/** A connection that held this long was a good one, so the next failure is the first of a new row. */
const STEADY_MS = 10_000;

/** The events of a stream across all its connections, without the ones about the connection itself. */
async function* follow(path: string, lastId: string, { signal, onLink }: LiveOptions, untilHidden: boolean): AsyncGenerator<ServerEvent> {
  for (let failures = 0; ; failures++) {
    if (untilHidden) await visible(signal);
    const connection = new AbortController();
    const stopWatching = untilHidden ? whenHidden(HIDDEN_MS, () => connection.abort()) : undefined;
    const opened = performance.now();
    let accepted = false;
    let fault = UNREACHABLE;
    try {
      for await (const event of events(path, lastId, AbortSignal.any([signal, connection.signal]))) {
        if (event.name === "refused") throw new Refused(refusal(event.data));
        if (event.name === "status") {
          const { state } = JSON.parse(event.data) as StatusEvent;
          if (state === "stopping") break;
          accepted = true;
          onLink?.(state);
          continue;
        }
        failures = 0;
        lastId = event.id ?? lastId;
        yield event;
      }
    } catch (error) {
      signal.throwIfAborted();
      if (error instanceof Refused) {
        const { status } = error.fault;
        if (accepted || (status !== 429 && status < 500)) throw error;
        fault = error.fault;
      } else if (!(error instanceof DOMException) && !(error instanceof TypeError)) throw error;
      // The rest is what a broken connection throws.
    } finally {
      stopWatching?.();
      connection.abort();
    }
    signal.throwIfAborted();
    if (accepted && performance.now() - opened > STEADY_MS) failures = 0;
    // One cut is mended before anybody would have read about it.
    if (!accepted) onLink?.(fault.status === 429 ? "busy" : "offline");
    await pause(retryDelay(fault, failures, Math.random()), signal);
  }
}

/** The events of one connection, ending with it. Throws `Refused` when the controller answers with anything else. */
export async function* events(path: string, lastId: string, signal: AbortSignal): AsyncGenerator<ServerEvent> {
  const silent = new AbortController();
  const until = async <T>(work: Promise<T>): Promise<T> => {
    // Only while something is awaited: a reader may take as long as it likes between two events.
    const timer = setTimeout(() => silent.abort(), SILENCE_MS);
    try {
      return await work;
    } finally {
      clearTimeout(timer);
    }
  };
  const response = await until(
    fetch(path, {
      headers: { accept: "text/event-stream", ...(lastId ? { "last-event-id": lastId } : null) },
      credentials: "same-origin",
      cache: "no-store",
      signal: AbortSignal.any([signal, silent.signal]),
    }),
  );
  if (!response.ok) throw new Refused(await faultOf(response));
  const reader = response.body!.pipeThrough(new TextDecoderStream()).getReader();
  try {
    for (let text = ""; ; ) {
      const { done, value } = await until(reader.read());
      if (done) return;
      text += value;
      let from = 0;
      for (let end; (end = text.indexOf("\n\n", from)) >= 0; from = end + 2) {
        const event: ServerEvent = { name: "message", id: null, data: "" };
        for (const line of text.slice(from, end).split("\n")) {
          if (line.startsWith("event: ")) event.name = line.slice(7);
          else if (line.startsWith("id: ")) event.id = line.slice(4);
          else if (line.startsWith("data: ")) event.data = line.slice(6);
        }
        // Without data it is a heartbeat.
        if (event.data) yield event;
      }
      text = text.slice(from);
    }
  } finally {
    void reader.cancel().catch(() => {});
  }
}

const STATUS: Record<string, number> = { unauthenticated: 401, forbidden: 403, not_found: 404 };

/** A refusal in the middle of a stream has no HTTP status of its own; its code says which one it would have been. */
function refusal(data: string): Fault {
  const { code, message, details } = JSON.parse(data) as Omit<Fault, "status">;
  return { status: STATUS[code] ?? 403, code, message, ...(details ? { details } : null) };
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

/** Calls `hidden` once the tab has been out of sight for `ms`. Returns what ends the watch. */
function whenHidden(ms: number, hidden: () => void): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const look = () => {
    clearTimeout(timer);
    if (document.visibilityState === "hidden") timer = setTimeout(hidden, ms);
  };
  document.addEventListener("visibilitychange", look);
  look();
  return () => {
    clearTimeout(timer);
    document.removeEventListener("visibilitychange", look);
  };
}

/** Resolves as soon as somebody can see the tab. */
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
