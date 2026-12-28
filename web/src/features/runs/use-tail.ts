"use client";
import { useEffect, useRef, useState } from "react";
import { get } from "@/api/browser";
import type { AttemptId } from "@/api/types";
import { follow, NOTHING, readTail, type Tail } from "./tail";

/** Lines that come faster than this are shown together: nobody reads them one by one. */
const TOGETHER_MS = 250;

/** The end of an attempt's log, kept current while `live`. Null until something is known. */
export function useTail(attempt: AttemptId | null, live: boolean, given: Tail | undefined): Tail | null {
  const [shown, setShown] = useState<{ of: AttemptId | null; tail: Tail | null }>({ of: attempt, tail: given ?? null });
  const held = useRef(shown);
  // Followed to its end: the last lines may come after the job's own.
  const [follows, setFollows] = useState<AttemptId | null>(null);
  if (live && attempt && follows !== attempt) setFollows(attempt);
  const following = follows !== null && follows === attempt;

  useEffect(() => {
    if (!attempt) return;
    const stop = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const show = (tail: Tail) => {
      held.current = { of: attempt, tail };
      timer ??= setTimeout(() => {
        timer = undefined;
        setShown(held.current);
      }, TOGETHER_MS);
    };
    void (async () => {
      let tail = held.current.of === attempt ? held.current.tail : null;
      if (!tail) {
        tail = await readTail((path) => get(path, stop.signal), attempt);
        if (stop.signal.aborted) return;
        held.current = { of: attempt, tail };
        setShown(held.current);
      }
      if (!following) return;
      const { logChunks, Refused } = await import("@/api/live");
      try {
        for await (const { frames } of logChunks(attempt, tail.to, { signal: stop.signal })) {
          tail = follow(tail, frames);
          show(tail);
        }
      } catch (error) {
        // The run's own stream says what is wrong with the connection.
        if (!(error instanceof Refused) && !stop.signal.aborted) throw error;
      }
    })().catch((error: unknown) => {
      if (!stop.signal.aborted) throw error;
    });
    return () => {
      clearTimeout(timer);
      stop.abort();
    };
  }, [attempt, following]);
  return shown.of === attempt ? shown.tail : attempt ? null : NOTHING;
}
