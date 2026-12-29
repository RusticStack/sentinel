"use client";
import { useEffect, useState } from "react";
import type { Backups } from "@/api/administration";
import { get } from "@/api/browser";
import type { Fault, Loaded } from "@/api/loaded";
import Final from "@/components/form/final";
import type { Proof } from "@/components/form/last-step";
import { Load } from "@/components/page/load";
import { Skeleton } from "@/components/ui/skeleton";
import { count, utc } from "@/lib/format";
import { overNumber } from "./settings";

/** Keeping fewer backups deletes the older ones. Load it with `later`. */
export default function FewerDialog({ keep, onConfirm, onClose }: { keep: number; onConfirm: (proof: Proof) => Promise<Fault | string | null>; onClose: () => void }) {
  const [found, setFound] = useState<Loaded<Backups> | null>(null);
  const [again, setAgain] = useState(0);
  useEffect(() => {
    const stop = new AbortController();
    get<Backups>("/api/v1/admin/backups", stop.signal).then(setFound, () => {});
    return () => stop.abort();
  }, [again]);
  const goes = found?.ok ? overNumber(found.value.backups, keep) : [];
  return (
    <Final
      title="Keep fewer backups?"
      action="Keep fewer"
      keep="Cancel"
      name="platform"
      last={goes.length ? `${count(goes.length, "backup")} ${goes.length === 1 ? "goes" : "go"} when the next one is made. Nobody can bring ${goes.length === 1 ? "it" : "them"} back. Until then a higher number keeps ${goes.length === 1 ? "it" : "them"}.` : `Nothing goes now. Above ${keep}, the oldest is deleted for good whenever one is made.`}
      counting={!found?.ok}
      onConfirm={onConfirm}
      onClose={onClose}
    >
      {found ? (
        <Load of={found} what="the backups" inside onRetry={() => (setFound(null), setAgain(again + 1))}>
          {({ backups }) =>
            goes.length ? (
              <>
                <p className="text-foreground">When the next one is made, this goes:</p>
                <p className="text-xl">
                  {goes.length} of {count(backups.length, "backup")}
                </p>
                <p className="text-muted-foreground">
                  {goes.length === 1 ? `The oldest, of ${utc(goes[0]!.started_ms)}.` : `The oldest, from ${utc(goes.at(-1)!.started_ms)} to ${utc(goes[0]!.started_ms)}.`}
                </p>
              </>
            ) : (
              <p className="text-muted-foreground">{backups.length ? `There ${backups.length === 1 ? "is" : "are"} ${count(backups.length, "backup")} now, so nothing goes yet.` : "There is no backup yet."}</p>
            )
          }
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
