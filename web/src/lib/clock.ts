"use client";
import { useSyncExternalStore } from "react";
import { now, setNow } from "./now";

/** The one clock of a page. It ticks once a second while somebody can see running time on it, and not at all otherwise. */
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

function tick() {
  second = now();
  for (const each of listeners) each();
}

function run() {
  const wanted = listeners.size > 0 && document.visibilityState !== "hidden";
  if (wanted && timer === undefined) timer = setInterval(tick, 1000);
  else if (!wanted) {
    clearInterval(timer);
    timer = undefined;
  }
}

function seen() {
  if (document.visibilityState !== "hidden") tick();
  run();
}

function subscribe(listener: () => void) {
  if (!listeners.size) document.addEventListener("visibilitychange", seen);
  listeners.add(listener);
  run();
  return () => {
    listeners.delete(listener);
    if (listeners.size) return;
    document.removeEventListener("visibilitychange", seen);
    run();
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
