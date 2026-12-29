import dynamic from "next/dynamic";
import { useContext } from "react";
import type { Opened } from "@/api/aggregate";
import type { Fault } from "@/api/loaded";
import type { AttemptId, EarlierAttempt, Job, Pipeline, Run } from "@/api/types";
import { LogPane, Nothing } from "@/components/log/log-pane";
import { Problem } from "@/components/page/load";
import { StateGlyph, StateWord } from "@/components/state";
import { Ago, Elapsed } from "@/components/time/elapsed";
import { barOf, noteOf } from "@/components/time/rows";
import { Button, buttonVariants } from "@/components/ui/button";
import { ChevronDownIcon, RotateCcwIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { MenuButton, type MenuEntry } from "@/components/ui/menu-button";
import { Skeleton } from "@/components/ui/skeleton";
import type { LogLook } from "@/features/logs/store";
import { failureGroups } from "@/features/runs/failures";
import { causeOf, endedAs } from "@/features/runs/said";
import { troubleOf } from "@/features/runs/trouble";
import { clock } from "@/lib/format";
import { jobHref } from "@/lib/routes";
import { hasError, lookOf, stateLabel } from "@/lib/states";
import { ErrorPanel, MACHINE } from "./error-panel";
import { Took } from "./job-column";
import { Choose, PaneHead } from "./pane-head";

// Most jobs have begun when somebody looks.
const JobWait = dynamic(() => import("@/features/queue/job-wait").then((all) => all.JobWait));

export interface JobPaneProps {
  run: Run;
  job: Job;
  attempt: AttemptId | null;
  pipeline: Pipeline | null;
  /** Null while it is read, or when it could not be: `fault` says so. */
  opened: Opened | null;
  fault: Fault | null;
  onRetry: () => void;
  onRerun: () => void;
  onCancel: () => void;
  look: LogLook;
  search: string;
  nonce: string | undefined;
}

/** One job: how it stands, why it failed, and its steps with their log. */
export function JobPane({ run, job, attempt, pipeline, opened, fault, onRetry, onRerun, onCancel, look, search, nonce }: JobPaneProps) {
  const earlier = attempt !== job.attempt;
  const before = earlier ? job.earlier.find((each) => each.attempt === attempt) : undefined;
  const cause = before ? causeOf(before, before.number) : causeOf(job, job.attempt_number);
  const planned = pipeline?.jobs.find(({ name }) => name === job.name);
  const group = !earlier && hasError(job.state) ? failureGroups(run.jobs).find(({ jobs }) => jobs.some(({ id }) => id === job.id)) : undefined;
  return (
    <>
      <PaneHead run={run} job={job} mark={before ? <StateGlyph state={before.state} size={12} label /> : undefined} action={earlier ? undefined : <Act job={job} onRerun={onRerun} onCancel={onCancel} />}>
        {earlier ? (
          before ? (
            <span>
              <StateWord state={before.state} /> {clock(before.finished_ms - before.started_ms)}
            </span>
          ) : (
            "An earlier attempt."
          )
        ) : (
          <span>
            <StateWord state={job.state}>{stateLabel(job.state, endedAs(job))}</StateWord> <Took job={job} />
          </span>
        )}
        {job.earlier.length ? <Attempts run={run} job={job} attempt={attempt} /> : null}
        {before && MACHINE[before.failure_class ?? ""] ? <span>{MACHINE[before.failure_class!]}</span> : cause && !(earlier && !before) ? <span className="max-md:hidden">{sentence(cause)}</span> : null}
        {earlier ? (
          <Link href={jobHref(run.id, job.id)} className="text-foreground underline decoration-line-strong underline-offset-3 hover:decoration-current">
            See the newest
          </Link>
        ) : null}
      </PaneHead>
      {group ? <ErrorPanel run={run} group={group} job={job.id} pipeline={pipeline} opened={opened} /> : null}
      {earlier ? null : <LastFault job={job} />}
      {attempt === null ? (
        <NotBegun run={run} job={job} pipeline={pipeline} />
      ) : opened ? (
        <LogPane key={attempt} run={run.id} job={job} image={planned?.image} services={planned?.services?.map(({ name }) => name) ?? []} attempt={attempt} opened={opened} reason={earlier ? null : job.failure} look={look} search={search} nonce={nonce} />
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

const sentence = (text: string) => `${text.charAt(0).toUpperCase()}${text.slice(1)}`;

/** What can be done about this one job. */
const Act = ({ job, onRerun, onCancel }: { job: Job; onRerun: () => void; onCancel: () => void }) =>
  job.terminal ? (
    // A job that was skipped has nothing to run again: the one it needed has.
    job.state !== "skipped" ? (
      <Button variant="ghost" size="sm" onClick={onRerun}>
        <RotateCcwIcon className="size-3.5" />
        <span className="max-sm:sr-only">Run job again</span>
      </Button>
    ) : null
  ) : (
    <Button size="sm" disabled={job.cancel_requested} onClick={onCancel}>
      {job.cancel_requested ? "Canceling…" : "Cancel job"}
    </Button>
  );

/** Which attempt is shown, and the others with how each ended, when, and who asked for it. */
function Attempts({ run, job, attempt }: { run: Run; job: Job; attempt: AttemptId | null }) {
  const choose = useContext(Choose);
  const of = ({ attempt, number, started_by }: Pick<EarlierAttempt, "number" | "started_by"> & { attempt: AttemptId | null }) => {
    const cause = causeOf({ started_by }, number);
    return { value: attempt ?? "", label: `Attempt ${number}`, about: cause ? sentence(cause) : undefined };
  };
  const { terminal_ms } = job.timestamps;
  const newest = { ...of({ attempt: job.attempt, number: job.attempt_number, started_by: job.started_by }), icon: <StateGlyph state={job.state} size={12} label className="mt-1" />, hint: terminal_ms === null ? stateLabel(job.state) : <Ago ms={terminal_ms} /> };
  const options = [newest, ...job.earlier.map((each) => ({ ...of(each), icon: <StateGlyph state={each.state} size={12} label className="mt-1" />, hint: <Ago ms={each.finished_ms} /> }))];
  const older = job.attempt_number - 1 - job.earlier.length;
  const items: MenuEntry[] = [{ choice: older > 0 ? `The newest ${options.length} of ${job.attempt_number} attempts` : "Attempts", value: attempt ?? "", closes: true, options, onChange: (value) => choose(jobHref(run.id, job.id, value && value !== job.attempt ? { attempt: value as AttemptId } : {})) }];
  const shown = options.find(({ value }) => value === (attempt ?? ""));
  return (
    <MenuButton items={items} align="start" menuLabel="Attempts of this job" menuClassName="max-w-96" className={buttonVariants({ variant: "ghost", size: "sm", className: "-mx-2 text-xs" })}>
      {shown?.label ?? "Attempts"}
      <ChevronDownIcon className="size-3.5 text-faint" />
    </MenuButton>
  );
}

/** What ended the attempt before, while the job runs again by itself because of it. */
function LastFault({ job }: { job: Job }) {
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

/** A job that no worker has taken: what it waits for, or why it never ran. */
function NotBegun({ run, job, pipeline }: { run: Run; job: Job; pipeline: Pipeline | null }) {
  const steps = pipeline?.jobs.find(({ name }) => name === job.name)?.steps ?? [];
  const queued = job.timestamps.queued_ms;
  const said = noteOf(job, barOf(job, run.queued_ms), run, pipeline);
  if (job.state === "queued") {
    return (
      <div className="min-h-0 flex-1 md:overflow-y-auto">
        <p className="px-(--gutter) pt-4 font-medium">
          Waits for a worker{queued !== null ? <> for <Elapsed since={queued} words /></> : null}
        </p>
        <JobWait job={job} tenant={run.repository.tenant} pipeline={pipeline} />
      </div>
    );
  }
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
