"use client";
import { useNow, useOverTime } from "@/lib/clock";
import { ago, counter, duration, exactly, timeOfDay } from "@/lib/format";
import { useZone } from "@/lib/zone";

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

/** When something was, in words. The title has the exact time. */
export function Ago({ ms, className }: { ms: number; className?: string }) {
  const zone = useZone();
  // The words change with the minute, counted from `ms`, and "yesterday" with one of them.
  const at = useOverTime((time) => ms + Math.floor((time - ms) / 60_000) * 60_000);
  return (
    <time dateTime={new Date(ms).toISOString()} title={exactly(ms, zone)} className={className} suppressHydrationWarning>
      {ago(ms, at, zone)}
    </time>
  );
}

/** Something that comes within hours: "at 14:20". */
export function At({ ms }: { ms: number }) {
  const zone = useZone();
  return (
    <time dateTime={new Date(ms).toISOString()} title={exactly(ms, zone)} suppressHydrationWarning>
      at {timeOfDay(ms, zone)}
    </time>
  );
}

/** Since when nothing has come from the controller. Only a browser can say so. */
export const NotLive = ({ since, busy }: { since: number; busy: boolean }) => <>{`Not live since ${new Date(since).toTimeString().slice(0, 5)}. ${busy ? "The controller is busy. This goes on by itself." : "Connecting again."}`}</>;
