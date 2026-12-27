"use client";
import { useSyncExternalStore } from "react";
import { useNow, useOverTime } from "@/lib/clock";
import { ago, counter, duration, utc } from "@/lib/format";

/** How long something has been going on, by the second. Only this text changes. */
export function Elapsed({ since, words, className }: { since: number; /** For a sentence: "1 min 36 s". */ words?: boolean; className?: string }) {
  const time = useNow();
  const ms = Math.max(0, time - since);
  return (
    <span className={className} suppressHydrationWarning>
      {words ? duration(Math.max(1000, Math.round(ms / 1000) * 1000)).replace(".0", "") : counter(ms)}
    </span>
  );
}

const never = () => () => {};

/** "8 min ago", and after a day the date in the reader's own time zone. The title has the full time. */
export function Ago({ ms, className }: { ms: number; className?: string }) {
  // To the half minute: nobody reads it faster.
  const at = useOverTime((time) => {
    // Counted from `ms`, so that an age never falls back when the step changes.
    const step = time - ms < 60_000 ? 5000 : 30_000;
    return ms + Math.floor((time - ms) / step) * step;
  });
  // The server does not know the zone. The browser puts its own in once it has taken the page over.
  const local = useSyncExternalStore(never, () => true, () => false);
  const zone = local ? new Date(ms).getTimezoneOffset() * -60_000 : 0;
  return (
    <time dateTime={new Date(ms).toISOString()} title={local ? new Date(ms).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "long" }) : utc(ms)} className={className} suppressHydrationWarning>
      {ago(ms + zone, at + zone)}
    </time>
  );
}

/** Since when nothing has come from the controller. Only a browser can say so. */
export const NotLive = ({ since, busy }: { since: number; busy: boolean }) => <>{`Not live since ${new Date(since).toTimeString().slice(0, 5)}. ${busy ? "The controller is busy. This goes on by itself." : "Connecting again."}`}</>;
