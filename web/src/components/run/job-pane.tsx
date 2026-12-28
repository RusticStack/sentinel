import type { Opened } from "@/api/aggregate";
import type { Fault } from "@/api/loaded";
import type { AttemptId, Job, Pipeline, Run } from "@/api/types";
import { LogPane, Nothing } from "@/components/log/log-pane";
import { Problem } from "@/components/page/load";
import { StateWord } from "@/components/state";
import { Elapsed } from "@/components/time/elapsed";
import { barOf, noteOf } from "@/components/time/rows";
import { Link } from "@/components/ui/link";
import { Skeleton } from "@/components/ui/skeleton";
import type { LogLook } from "@/features/logs/store";
import { failureGroups } from "@/features/runs/failures";
import { jobHref } from "@/lib/routes";
import { isFailure } from "@/lib/states";
import { ErrorPanel } from "./error-panel";
import { Took } from "./job-column";
import { PaneHead } from "./pane-head";

export interface JobPaneProps {
  run: Run;
  job: Job;
  attempt: AttemptId | null;
  pipeline: Pipeline | null;
  /** Null while it is read, or when it could not be: `fault` says so. */
  opened: Opened | null;
  fault: Fault | null;
  onRetry: () => void;
  look: LogLook;
  search: string;
  nonce: string | undefined;
}

/** One job: how it stands, why it failed, and its steps with their log. */
export function JobPane({ run, job, attempt, pipeline, opened, fault, onRetry, look, search, nonce }: JobPaneProps) {
  const earlier = attempt !== job.attempt;
  const group = !earlier && isFailure(job.state) ? failureGroups(run.jobs).find(({ jobs }) => jobs.some(({ id }) => id === job.id)) : undefined;
  return (
    <>
      <PaneHead run={run} job={job}>
        {earlier ? (
          <>
            An earlier attempt.{" "}
            <Link href={jobHref(run.id, job.id)} className="text-foreground underline decoration-line-strong underline-offset-3 hover:decoration-current">
              See the newest
            </Link>
          </>
        ) : (
          <>
            <StateWord state={job.state} /> <Took job={job} />
            {job.fence > 1 ? `, attempt ${job.fence}` : null}
          </>
        )}
      </PaneHead>
      {group ? <ErrorPanel run={run} group={group} job={job.id} pipeline={pipeline} opened={opened} /> : null}
      {attempt === null ? (
        <NotBegun run={run} job={job} pipeline={pipeline} />
      ) : opened ? (
        <LogPane key={attempt} run={run.id} job={job} attempt={attempt} opened={opened} reason={earlier ? null : job.failure} look={look} search={search} nonce={nonce} />
      ) : fault ? (
        <Problem fault={fault} what="this job" onRetry={onRetry} />
      ) : (
        <div aria-busy="true" className="flex flex-1 flex-col gap-3 px-(--gutter) py-4">
          {[24, 52, 38, 61].map((width) => (
            <span key={width} style={{ width: `${width}%` }}>
              <Skeleton className="h-3" />
            </span>
          ))}
        </div>
      )}
    </>
  );
}

/** A job that no worker has taken: what it waits for, or why it never ran. */
function NotBegun({ run, job, pipeline }: { run: Run; job: Job; pipeline: Pipeline | null }) {
  const steps = pipeline?.jobs.find(({ name }) => name === job.name)?.steps ?? [];
  const queued = job.timestamps.queued_ms;
  const said = noteOf(job, barOf(job, run.queued_ms), run, pipeline);
  return (
    <Nothing title={said ?? (job.terminal ? "It never began" : "Waits for a worker")}>
      {!said && !job.terminal && queued !== null ? (
        <>
          For <Elapsed since={queued} words />.{" "}
        </>
      ) : null}
      {steps.length ? `Its steps: ${steps.map(({ id }) => id).join(", ")}.` : null}
    </Nothing>
  );
}
