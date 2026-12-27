import { memo } from "react";
import type { AttemptId, Job } from "@/api/types";
import { StateGlyph } from "@/components/state";
import { place } from "@/components/time/axis";
import { Link } from "@/components/ui/link";
import type { LogStep } from "@/features/logs/document";
import { clock } from "@/lib/format";
import { logHref } from "@/lib/routes";
import { lookOf, stateLabel } from "@/lib/states";
import { cn } from "@/lib/utils";

/** An error or a warning that was recognised, and the frame it stands in. */
export interface Finding {
  severity: "error" | "warning";
  message: string;
  /** Where in the repository. */
  place: string | null;
  seq: number;
}

const ROW = "flex w-full items-center gap-2 px-(--gutter) py-1 text-left text-xs -outline-offset-2! transition-colors hover:bg-muted aria-[current]:bg-accent";
const tookOf = ({ timestamps: { leased_ms, terminal_ms } }: Job) => (leased_ms !== null && terminal_ms !== null ? terminal_ms - leased_ms : null);

/** What there is beside this log: the other jobs, its own steps, and what was found in it. New lines do not concern it. */
export const LogRail = memo(function LogRail({ run, jobs, attempt, steps, running, current, findings, onStep, onFinding }: { run: string; jobs: Job[]; attempt: AttemptId; steps: LogStep[]; running: number | null; /** The step that is on the screen. */ current: number | null; findings: Finding[]; onStep: (step: number) => void; onFinding: (finding: Finding) => void }) {
  let all = 0;
  const starts = steps.map(({ duration_ns = 0 }) => (all += duration_ns) - duration_ns);
  return (
    <aside aria-label="Beside the log" className="flex w-60 shrink-0 flex-col overflow-y-auto border-r pb-4 max-xl:hidden">
      <Part title="Steps">
        <ol>
          {steps.map((step, i) => (
            <li key={step.index}>
              <button type="button" aria-current={current === step.index ? "step" : undefined} onClick={() => onStep(step.index)} className={cn(ROW, "relative min-h-9 flex-wrap gap-y-0 pb-2.5")}>
                <StepMark step={step} running={running === step.index} />
                <span className="min-w-0 flex-1 truncate" title={step.id}>
                  {step.id}
                </span>
                <span className="text-muted-foreground">{step.duration_ns === undefined ? "" : clock(step.duration_ns / 1e6)}</span>
                {step.duration_ns && all ? (
                  <span aria-hidden="true" className="absolute right-(--gutter) bottom-1 left-[calc(var(--gutter)+1.25rem)] h-0.5">
                    <span className={cn("absolute inset-y-0 min-w-0.5 rounded-sm", ["failed", "timed-out"].includes(lookOf(step.outcome ?? "")) ? "bg-fail" : "bg-trace")} style={{ left: place(starts[i]!, all), width: place(step.duration_ns, all) }} />
                  </span>
                ) : null}
              </button>
            </li>
          ))}
        </ol>
      </Part>
      {findings.length ? (
        <Part title="Found in this log">
          <ul>
            {findings.map((finding, i) => (
              <li key={i}>
                <button type="button" onClick={() => onFinding(finding)} className={cn(ROW, "items-start")}>
                  <span className="flex h-4.5 items-center">
                    <StateGlyph state={finding.severity === "error" ? "failed" : "warning"} size={12} label={finding.severity === "error" ? "Error" : "Warning"} />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="line-clamp-2 [overflow-wrap:anywhere]">{finding.message}</span>
                    {finding.place ? (
                      <span className="block truncate font-mono text-faint" title={finding.place}>
                        {finding.place.split("/").at(-1)}
                      </span>
                    ) : null}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </Part>
      ) : null}
      {jobs.length > 1 ? (
        <Part title="Jobs">
          <ul>
            {jobs.map((job) => (
              <li key={job.id}>
                {job.attempt ? (
                  <Link href={logHref(run, job.attempt)} aria-current={job.attempt === attempt ? "page" : undefined} className={cn(ROW, "min-h-7")}>
                    <JobLine job={job} />
                  </Link>
                ) : (
                  <span className={cn(ROW, "min-h-7 text-muted-foreground hover:bg-transparent")}>
                    <JobLine job={job} />
                  </span>
                )}
              </li>
            ))}
          </ul>
        </Part>
      ) : null}
    </aside>
  );
});

function JobLine({ job }: { job: Job }) {
  const took = tookOf(job);
  return (
    <>
      <StateGlyph state={job.state} size={12} label />
      <span className="min-w-0 flex-1 truncate" title={job.name}>
        {job.name}
      </span>
      <span className="text-muted-foreground">{took === null ? "" : clock(took)}</span>
    </>
  );
}

/** A step's own mark. While nothing has been reported about it, only that it runs is known. */
export function StepMark({ step, running }: { step: LogStep; running: boolean }) {
  return (
    <span className="flex w-3 shrink-0 justify-center">
      {step.outcome || running ? <StateGlyph state={step.outcome ?? "running"} size={12} label={step.outcome ? stateLabel(step.outcome) : "Running"} /> : <span className="size-1 rounded-full bg-trace" />}
    </span>
  );
}

const Part = ({ title, children }: { title: string; children: React.ReactNode }) => (
  <section aria-label={title} className="pt-2">
    <h2 className="px-(--gutter) text-xs leading-8 font-medium text-muted-foreground">{title}</h2>
    {children}
  </section>
);
