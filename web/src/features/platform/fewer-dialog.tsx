"use client";
import { useEffect, useState } from "react";
import type { Backups, PlatformSettings } from "@/api/administration";
import { get } from "@/api/browser";
import type { Fault, Loaded } from "@/api/loaded";
import Final from "@/components/form/final";
import type { Proof } from "@/components/form/last-step";
import { Load } from "@/components/page/load";
import { Skeleton } from "@/components/ui/skeleton";
import { days } from "@/lib/amounts";
import { count, duration, utc } from "@/lib/format";
import { overNumber, reachOf } from "./settings";

type Schedule = PlatformSettings["backup"];

const long = (ms: number) => (ms < 86_400_000 ? duration(ms) : days(ms));

/** Fewer backups, or the same number made more often, delete the older ones sooner. Load it with `later`. */
export default function FewerDialog({ was, next, onConfirm, onClose }: { was: Schedule; next: Schedule; onConfirm: (proof: Proof) => Promise<Fault | string | null>; onClose: () => void }) {
  const [found, setFound] = useState<Loaded<Backups> | null>(null);
  const [again, setAgain] = useState(0);
  useEffect(() => {
    const stop = new AbortController();
    get<Backups>("/api/v1/admin/backups", stop.signal).then(setFound, () => {});
    return () => stop.abort();
  }, [again]);
  // Those made by hand are counted apart, and no schedule deletes them.
  const all = found?.ok ? found.value.backups.filter(({ by_hand }) => !by_hand) : [];
  const fewer = next.keep < was.keep;
  const sooner = next.interval_secs < was.interval_secs;
  const reach = long(reachOf(next));
  const first = fewer ? overNumber(all, next.keep) : [];
  // Each new one pushes out the oldest.
  const goes = first.length || !sooner ? first : all;
  const it = goes.length === 1 ? "it" : "them";
  const when = goes === first ? "when the next one is made" : `within ${reach}`;
  return (
    <Final
      title={fewer ? "Keep fewer backups?" : "Keep backups for less time?"}
      action={fewer ? "Keep fewer" : "Keep less"}
      keep="Cancel"
      name="platform"
      last={goes.length ? `${count(goes.length, "backup")} ${goes.length === 1 ? "goes" : "go"} ${when}. Nobody can bring ${it} back. Until then the old values keep ${it}.` : "Nothing goes now. From then on the oldest is deleted for good sooner than before."}
      counting={!found?.ok}
      onConfirm={onConfirm}
      onClose={onClose}
    >
      {found ? (
        <Load of={found} what="the backups" inside onRetry={() => (setFound(null), setAgain(again + 1))}>
          {() => (
            <>
              {goes.length ? (
                <>
                  <p className="text-foreground">{goes === first ? "When the next one is made, this goes:" : `Within ${reach}, as new ones push out the old, this goes:`}</p>
                  <p className="text-xl">
                    {goes.length} of {count(all.length, "backup")}
                  </p>
                  <p className="text-muted-foreground">{goes.length === 1 ? `Of ${utc(goes[0]!.started_ms)}.` : `From ${utc(goes.at(-1)!.started_ms)} to ${utc(goes[0]!.started_ms)}.`}</p>
                </>
              ) : (
                <p className="text-muted-foreground">{all.length ? `There ${all.length === 1 ? "is" : "are"} ${count(all.length, "backup")} now, so nothing goes yet.` : "There is no backup yet."}</p>
              )}
              <p className="text-muted-foreground">
                Backups then reach back {reach}, now {long(reachOf(was))}.
              </p>
            </>
          )}
        </Load>
      ) : (
        <div role="status">
          <span className="sr-only">Counting the backups that would go</span>
          <Skeleton className="h-16" />
        </div>
      )}
    </Final>
  );
}
