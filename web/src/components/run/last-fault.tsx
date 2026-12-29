import type { EarlierAttempt } from "@/api/types";
import { faultOf } from "@/features/runs/fault";

/** What of the machines ended an attempt. `label` names the region. */
export default function LastFault({ attempt, label }: { attempt: EarlierAttempt; label: string }) {
  const { title, detail } = faultOf(attempt);
  return (
    <section aria-label={label} className="border-b bg-warn-tint px-(--gutter) py-2.5">
      <p className="[overflow-wrap:anywhere]">
        <span className="text-muted-foreground">Attempt {attempt.number} ended by a fault.</span> {title}
      </p>
      {detail ? <p className="mt-1 line-clamp-3 font-mono text-xs leading-5 whitespace-pre-wrap text-muted-foreground [font-size-adjust:ch-width_0.6] [overflow-wrap:anywhere]">{detail}</p> : null}
    </section>
  );
}
