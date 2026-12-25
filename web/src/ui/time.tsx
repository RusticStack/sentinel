"use client";
import { useSyncExternalStore } from "react";
import { ago, utc } from "@/lib/format";

/** One timer for everything on the page that shows time at the same pace. */
function clock(every: number) {
  let now = Date.now();
  let timer: ReturnType<typeof setInterval> | undefined;
  const listeners = new Set<() => void>();
  return {
    read: () => now,
    subscribe(listener: () => void) {
      listeners.add(listener);
      timer ??= setInterval(() => {
        now = Date.now();
        for (const each of listeners) each();
      }, every);
      return () => {
        listeners.delete(listener);
        if (listeners.size) return;
        clearInterval(timer);
        timer = undefined;
      };
    },
  };
}

const slow = clock(30_000);
const second = clock(1000);
const still: typeof slow = { read: slow.read, subscribe: () => () => {} };
const onServer = typeof window === "undefined";

function useClock({ read, subscribe }: typeof still): number {
  return useSyncExternalStore(subscribe, read, onServer ? Date.now : read);
}

/** The time by the second while `ticking`; a page about something finished redraws nothing. */
export const useSeconds = (ticking: boolean) => useClock(ticking ? second : still);

export function Ago({ ms }: { ms: number }) {
  const now = useClock(slow);
  return (
    <time dateTime={new Date(ms).toISOString()} title={utc(ms)} suppressHydrationWarning>
      {ago(ms, now)}
    </time>
  );
}
