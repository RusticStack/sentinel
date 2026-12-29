import type { Job } from "@/api/types";
import { troubleOf } from "@/features/runs/trouble";
import { lookOf } from "@/lib/states";
import { MACHINE } from "./error-panel";

/** What ended the attempt before, while the job runs again by itself because of it. */
export function LastFault({ job }: { job: Job }) {
  const [last] = job.earlier;
  if (job.terminal || job.started_by || !last || lookOf(last.state) !== "infra") return null;
  const said = last.failure?.message?.trim();
  const trouble = troubleOf(said);
  const detail = trouble ? trouble.detail : said;
  return (
    <section aria-label="Its last fault" className="border-b bg-warn-tint px-(--gutter) py-2.5">
      <p className="[overflow-wrap:anywhere]">
        <span className="text-muted-foreground">Attempt {last.number} ended by a fault.</span> {trouble ? `${trouble.title}.` : (MACHINE[last.failure_class ?? ""] ?? "Nothing more is known.")}
      </p>
      {detail ? <p className="mt-1 line-clamp-3 font-mono text-xs leading-5 whitespace-pre-wrap text-muted-foreground [font-size-adjust:ch-width_0.6] [overflow-wrap:anywhere]">{detail}</p> : null}
    </section>
  );
}
