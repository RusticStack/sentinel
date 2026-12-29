"use client";
import { useEffect, useState } from "react";
import type { CleanupPreview, WaitingRetention } from "@/api/administration";
import type { Fault, Loaded } from "@/api/loaded";
import Final from "@/components/form/final";
import type { Proof } from "@/components/form/last-step";
import { Load } from "@/components/page/load";
import { Skeleton } from "@/components/ui/skeleton";
import { days } from "@/lib/amounts";
import { bytes, count } from "@/lib/format";
import { countGoes } from "./count";
import { Goes } from "./goes";

/** A time that gets shorter. */
export interface Shortened {
  kind: WaitingRetention["kind"];
  /** Null takes over the time from above. */
  secs: number | null;
  ms: number;
}

interface ShorterDialogProps {
  /** Answers what a shorter time would delete. */
  path: string;
  subject: string;
  /** What has to be typed. */
  name: string;
  shortened: Shortened[];
  /** For the whole platform: what goes is listed by organization. */
  everybody?: boolean;
  onConfirm: (proof: Proof) => Promise<Fault | string | null>;
  onClose: () => void;
}

/** Keeping logs or artifacts for less time deletes what is older. Load it with `later`. */
export default function ShorterDialog({ path, subject, name, shortened, everybody, onConfirm, onClose }: ShorterDialogProps) {
  const [found, setFound] = useState<Loaded<CleanupPreview[]> | null>(null);
  const [again, setAgain] = useState(0);
  // The page behind the dialog does not change while it is open.
  useEffect(() => {
    const stop = new AbortController();
    const read = async () => {
      const all: CleanupPreview[] = [];
      for (const { kind, secs } of shortened) {
        const each = await countGoes(`${path}?kind=${kind}${secs === null ? "" : `&retention_secs=${secs}`}`, stop.signal);
        if (!each.ok) return setFound(each);
        all.push(each.value);
      }
      setFound({ ok: true, value: all });
    };
    read().catch(() => {});
    return () => stop.abort();
  }, [again]);
  const goes = found?.ok ? found.value.filter(({ items }) => items).map((each) => `${each.kind === "artifacts" ? "up to " : ""}${bytes(each.bytes)} of ${each.kind} in ${count(each.runs, "run")}`) : [];
  return (
    <Final
      title={`Keep less for ${subject}?`}
      action="Keep less"
      keep="Cancel"
      name={name}
      last={`${goes.length ? `${goes.join(" and ").replace(/^u/, "U")} go. Nobody can bring them back.` : "Nothing is that old now. What gets older goes for good."} It begins in ten minutes; until then it can be called off here.`}
      counting={!found?.ok}
      onConfirm={onConfirm}
      onClose={onClose}
    >
      {found ? (
        <Load of={found} what="what would be deleted" inside onRetry={() => (setFound(null), setAgain(again + 1))}>
          {(all) =>
            all.map((each, i) => (
              <section key={each.kind} aria-label={each.kind} className="flex flex-col gap-1 not-first:mt-4">
                <p className="text-foreground">
                  {each.kind === "logs" ? "Logs" : "Artifacts"} older than {days(shortened[i]!.ms)}:
                </p>
                <Goes {...each} everybody={everybody} />
              </section>
            ))
          }
        </Load>
      ) : (
        <div role="status">
          <span className="sr-only">Counting what would be deleted</span>
          <Skeleton className="h-24" />
        </div>
      )}
    </Final>
  );
}
