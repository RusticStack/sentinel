"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { explain, get } from "@/api/browser";
import type { AttemptId, LogFrame, LogMatches } from "@/api/types";
import type { LogStore } from "./store";

const PER_PAGE = 200;
/** One search goes through at most this many 4 MiB stretches before it asks whether to go on. */
const STRETCHES = 32;
const KEPT = 1000;
const TYPING_MS = 250;

export interface Match extends LogFrame {
  /** Which of its frame's matches this is. */
  nth: number;
}

export interface Found {
  needle: string;
  matches: Match[];
  /** Where to go on; null once the whole stored log was searched. */
  more: { after: number; carry: string | null } | null;
  busy: boolean;
  error: string | null;
}

/** Exact text in the whole log, looked for by the controller. */
export function useSearch(attempt: AttemptId, store: LogStore, initial: string) {
  const [text, setText] = useState(initial);
  const [found, setFound] = useState<Found | null>(null);
  const [at, setAt] = useState(-1);
  /** The search in progress; a newer one ends it, so a late answer can never mix two searches. */
  const running = useRef<AbortController | null>(null);

  const go = useCallback(
    (matches: Match[], index: number, needle: string) => {
      const match = matches[index];
      if (!match) return;
      setAt(index);
      void store.show({ seq: match.seq, row: 0 }, { find: { needle, nth: match.nth } });
    },
    [store],
  );

  const search = useCallback(
    async (needle: string, before: Found | null, quiet = false) => {
      running.current?.abort();
      const stop = new AbortController();
      running.current = stop;
      const matches = before ? [...before.matches] : [];
      let from = before?.more ?? { after: 0, carry: null as string | null };
      let more: Found["more"] = from;
      let error: string | null = null;
      if (!before) setAt(-1);
      setFound({ needle, matches, more, busy: true, error });
      try {
        for (let i = 0; i < STRETCHES && more && matches.length < (before?.matches.length ?? 0) + PER_PAGE; i++) {
          const query = new URLSearchParams({ q: needle, after: String(from.after), limit: String(PER_PAGE) });
          if (from.carry) query.set("carry", from.carry);
          const page = await get<LogMatches>(`/api/v1/attempts/${attempt}/logs/search?${query}`, stop.signal);
          if (!page.ok) {
            error = explain(page.error);
            break;
          }
          for (const match of page.value.matches) {
            const last = matches.at(-1);
            matches.push({ ...match, nth: last?.seq === match.seq ? last.nth + 1 : 0 });
          }
          more = page.value.next_after === null ? null : { after: page.value.next_after, carry: page.value.next_carry };
          if (more) from = more;
        }
      } catch (error) {
        if (stop.signal.aborted) return;
        throw error;
      }
      setFound({ needle, matches, more: matches.length < KEPT ? more : null, busy: false, error });
      if (before || quiet || !matches.length) return;
      // As in a browser: the first one from where the reader is.
      const seen = store.seen().from?.seq ?? 0;
      const next = matches.findIndex(({ seq }) => seq >= seen);
      go(matches, next < 0 ? 0 : next, needle);
    },
    [attempt, store, go],
  );

  const opened = useRef(false);
  useEffect(() => {
    // A link with a text and a line marks the text, and stays at the line.
    const quiet = !opened.current;
    opened.current = true;
    if (!text) {
      running.current?.abort();
      setFound(null);
      setAt(-1);
      store.current = null;
      return;
    }
    const timer = setTimeout(() => void search(text, null, quiet), quiet ? 0 : TYPING_MS);
    return () => clearTimeout(timer);
  }, [text, search, store]);
  useEffect(() => () => running.current?.abort(), []);

  const next = (by: 1 | -1) => {
    if (found?.matches.length) go(found.matches, at < 0 ? (by === 1 ? 0 : found.matches.length - 1) : (at + by + found.matches.length) % found.matches.length, found.needle);
  };
  return { text, setText, found, at, next, more: () => found && void search(found.needle, found) };
}

export function summary({ matches, more, busy, error }: Found, at: number): string {
  if (error) return `The search stopped: ${error}`;
  if (busy && !matches.length) return "Searching";
  if (!matches.length) return more ? "None so far" : "Not in this log";
  const all = `${matches.length.toLocaleString("en")}${more ? "+" : ""}`;
  return at < 0 ? `${all} found` : `${(at + 1).toLocaleString("en")} of ${all}`;
}
