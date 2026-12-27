"use client";
import { useSyncExternalStore } from "react";
import { now, setNow } from "./now";

/** The one clock of a page. It ticks once a second while something shows running time, and not at all otherwise. */
let second = Date.now();
let timer: ReturnType<typeof setInterval> | undefined;
const listeners = new Set<() => void>();
const onServer = typeof window === "undefined";

/** Takes the server's time from a page it rendered. Call it while rendering, before anything reads the clock. */
export function correct(serverMs: number) {
  if (onServer) return;
  const [page] = performance.getEntriesByType("navigation") as PerformanceNavigationTiming[];
  // The time belongs to the moment the answer began, not to the moment its script runs.
  const since = page ? performance.now() - page.responseStart : 0;
  setNow(serverMs, since < 10_000 ? since : 0);
  second = now();
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  timer ??= setInterval(() => {
    second = now();
    for (const each of listeners) each();
  }, 1000);
  return () => {
    listeners.delete(listener);
    if (listeners.size) return;
    clearInterval(timer);
    timer = undefined;
  };
}

const never = () => () => {};
const read = () => second;

/** The time by the second while `ticking`. Whoever shows it says `suppressHydrationWarning`: the server was earlier. */
export const useNow = (ticking = true) => useSyncExternalStore(ticking ? subscribe : never, read, onServer ? now : read);

/**
 * A number worked out from the time. The component renders again only when the number changes. Where it decides which
 * words or elements there are, `first` is the time the server read the page at: both then write the same.
 */
export function useOverTime(work: (now: number) => number, ticking = true, first?: number) {
  return useSyncExternalStore(ticking ? subscribe : never, () => work(second), () => work(first ?? (onServer ? now() : second)));
}
