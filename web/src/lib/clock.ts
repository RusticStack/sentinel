"use client";
import { createContext, createElement, type ReactNode, use, useState, useSyncExternalStore } from "react";
import { now, setNow } from "./now";

/** The one clock of a page. It ticks once a second while somebody can see running time on it, and not at all otherwise. */
let second = Date.now();
let timer: ReturnType<typeof setInterval> | undefined;
const listeners = new Set<() => void>();
const onServer = typeof window === "undefined";

/** Takes the server's time from a page it rendered. */
function correct(serverMs: number) {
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

/** The time at which the server drew the page. */
const Drawn = createContext<number | null>(null);

/** Around everything that reads the clock. */
export function ClockOf({ at, children }: { at: number; children: ReactNode }) {
  // Before anything below reads it.
  useState(() => correct(at));
  return createElement(Drawn, { value: at }, children);
}

/** On a slow device seconds pass before a page is taken over. Until then it counts from the time it was drawn at, or a run that has just passed a mark would have other elements than the server wrote. */
function useDrawnAt(): number {
  return use(Drawn) ?? (onServer ? now() : second);
}

const never = () => () => {};
const read = () => second;

/** The time by the second while `ticking`. */
export function useNow(ticking = true) {
  const drawn = useDrawnAt();
  return useSyncExternalStore(ticking ? subscribe : never, read, () => drawn);
}

/**
 * A number worked out from the time. The component renders again only when the number changes. `first` is for what was
 * read at another time than the page was drawn at.
 */
export function useOverTime(work: (now: number) => number, ticking = true, first?: number) {
  const drawn = useDrawnAt();
  return useSyncExternalStore(ticking ? subscribe : never, () => work(second), () => work(first ?? drawn));
}
