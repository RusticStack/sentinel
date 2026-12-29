"use client";
import type { WaitingRetention } from "@/api/administration";
import { useChange } from "@/components/form/use-change";
import { At } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";
import { days } from "@/lib/amounts";
import { useOverTime } from "@/lib/clock";

interface WaitingProps {
  /** Where it is called off; null for a reader who may not. */
  path: string | null;
  subject: string;
  /** Whose time holds when it says none. */
  above: string;
  waiting: WaitingRetention[];
}

/** Shorter times that are saved and do not hold yet. */
export function Waiting({ path, subject, above, waiting }: WaitingProps) {
  const { busy, press } = useChange();
  if (!waiting.length) return null;
  return (
    <ul aria-label={`Shorter times of ${subject}`} className="divide-y border-b bg-warn-tint">
      {waiting.map((one) => (
        <li key={one.kind} className="flex flex-wrap items-center gap-x-6 gap-y-1 px-(--gutter) py-2.5">
          <p className="min-w-0 flex-1 basis-72">
            {one.kind === "logs" ? "Logs" : "Artifacts"} will be kept {one.retention_ms === null ? `as long as ${above} says` : days(one.retention_ms)}. What is older is deleted <At ms={one.starts_ms} />.
          </p>
          {path ? <CallOff {...one} busy={busy !== null} onPress={() => press(one.kind, `${path}?kind=${one.kind}`, { method: "DELETE" }, `Called off. The ${one.kind} are kept as long as before.`, "It goes on.")} /> : null}
        </li>
      ))}
    </ul>
  );
}

function CallOff({ starts_ms, busy, onPress }: WaitingRetention & { busy: boolean; onPress: () => void }) {
  const waits = useOverTime((now) => Number(now < starts_ms)) === 1;
  return waits ? (
    <Button size="sm" disabled={busy} onClick={onPress}>
      Call off
    </Button>
  ) : null;
}
