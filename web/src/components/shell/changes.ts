"use client";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import type { Topic } from "@/api/live";
import type { Fault } from "@/api/loaded";
import { now } from "@/lib/now";

/**
 * What a tab hears about the reader's work, and who reads again when it says that something changed. Between two
 * changes nothing is asked, and nothing at all while nobody can see the tab.
 */

/** Changes that come together are one read. */
const JOIN_MS = 100;
/** A busy installation changes all the time; a page follows it no faster than this, unless it says otherwise. */
const EVERY_MS = 2_000;
const AGAIN_MS = 60_000;
/** The clocks of the server and the browser may differ by this much. */
const SKEW_MS = 2_000;

/** What makes a page read again. `shown`: its tab can be seen again, for what the stream does not tell of. */
export type Cause = Topic | "shown";

export interface Following {
  /** Since when nothing new arrives. */
  since: number | null;
  /** The session is over, so nothing will. */
  ended: boolean;
}

interface Reader {
  topics: readonly Cause[];
  wants: Set<Cause>;
  read: (of: Cause[]) => Promise<Fault | null>;
  every: number;
  failed: (failures: number) => void;
  failures: number;
  timer?: ReturnType<typeof setTimeout>;
  busy: boolean;
  gone: boolean;
  /** When the last read ended. */
  last: number;
}

const readers = new Set<Reader>();
/** When something of it last changed. A page read before that and shown after it has missed the event. */
const newest = new Map<Cause, number>();
const START: Following = { since: null, ended: false };
let stream = START;
const watchers = new Set<() => void>();

function say(next: Partial<Following>) {
  if (Object.entries(next).every(([name, value]) => stream[name as keyof Following] === value)) return;
  stream = { ...stream, ...next };
  for (const each of watchers) each();
}

function want(reader: Reader, topics: readonly Cause[]) {
  for (const topic of topics) if (reader.topics.includes(topic)) reader.wants.add(topic);
  plan(reader);
}

function plan(reader: Reader) {
  if (reader.timer !== undefined || reader.busy || reader.gone || !reader.wants.size || document.visibilityState === "hidden") return;
  const rest = Math.min(reader.every * 2 ** reader.failures, AGAIN_MS);
  reader.timer = setTimeout(async () => {
    reader.timer = undefined;
    if (document.visibilityState === "hidden") return;
    const of = [...reader.wants];
    reader.wants.clear();
    reader.busy = true;
    const fault = await reader.read(of);
    reader.busy = false;
    if (reader.gone) return;
    reader.last = performance.now();
    if (fault?.status === 401) return say({ ended: true });
    reader.failures = fault ? reader.failures + 1 : 0;
    reader.failed(reader.failures);
    if (fault) for (const topic of of) reader.wants.add(topic);
    plan(reader);
  }, Math.max(JOIN_MS, reader.last + rest - performance.now()));
}

const seen = () => {
  if (document.visibilityState === "hidden") return;
  for (const each of readers) want(each, ["shown"]);
};

/** Follows the stream until the returned function is called. `reader`: whose session it is. `position`: where the page's reads began. */
export function listen(reader: string, tenant: string | null, position: string | null): () => void {
  const over = new AbortController();
  say(START);
  document.addEventListener("visibilitychange", seen);
  void (async () => {
    // After the page has come: what changed meanwhile, the first answer says.
    const live = await import("@/api/live").catch(() => null);
    if (over.signal.aborted) return;
    if (!live) return say({ since: now() });
    try {
      const options = { signal: over.signal, onLink: (link: string) => say({ since: link === "live" ? null : (stream.since ?? now()) }) };
      for await (const topics of live.changes(reader, tenant, position, options)) {
        for (const topic of topics) newest.set(topic, now());
        for (const each of readers) want(each, topics);
      }
    } catch (error) {
      if (over.signal.aborted) return;
      if (!(error instanceof live.Refused)) throw error;
      say(error.fault.status === 401 ? { ended: true } : { since: stream.since ?? now() });
    }
  })();
  return () => {
    over.abort();
    document.removeEventListener("visibilitychange", seen);
  };
}

function watch(watcher: () => void) {
  watchers.add(watcher);
  return () => void watchers.delete(watcher);
}

/**
 * Calls `read` when something of `topics` changed, with what did. It answers with what went wrong, and is then called
 * again. `at`: when the server read what the page began with. `topics` is a constant.
 */
export function useChanges<C extends Cause>(topics: readonly C[], at: number, read: (of: C[]) => Promise<Fault | null>, every = EVERY_MS): Following {
  const latest = useRef(read);
  latest.current = read;
  const began = useRef(at);
  const [failing, setFailing] = useState<number | null>(null);
  useEffect(() => {
    const reader: Reader = {
      topics,
      wants: new Set(),
      // Only what is in `topics` is ever wanted.
      read: (of) => latest.current(of as C[]),
      every,
      // One lost answer is mended before anybody would have read about it.
      failed: (failures) => setFailing((was) => (failures > 1 ? (was ?? now()) : null)),
      failures: 0,
      busy: false,
      gone: false,
      last: 0,
    };
    readers.add(reader);
    want(reader, topics.filter((topic) => (newest.get(topic) ?? 0) > began.current - SKEW_MS));
    return () => {
      reader.gone = true;
      clearTimeout(reader.timer);
      readers.delete(reader);
    };
  }, [topics, every]);
  const { since, ended } = useSyncExternalStore(watch, () => stream, () => START);
  return { since: since ?? failing, ended };
}

/** For a page without a part of its own that reads: the server makes it again. */
export function Refresh({ on, at }: { on: readonly Cause[]; at: number }) {
  const router = useRouter();
  // The server sends the same list as a new one each time, and following it anew would read again at once.
  const [topics] = useState(on);
  useChanges(topics, at, async () => {
    router.refresh();
    return null;
  });
  return null;
}
