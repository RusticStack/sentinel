"use client";
import dynamic from "next/dynamic";
import { useMemo, useState } from "react";
import type { RunDetails } from "@/api/aggregate";
import type { Loaded } from "@/api/loaded";
import type { Artifact, Job, Pipeline, Run } from "@/api/types";
import { StateGlyph } from "@/components/state";
import { forecast } from "@/components/time/forecast";
import { countOf, type Filter } from "@/components/time/rows";
import { Timeline } from "@/components/time/timeline";
import { Link } from "@/components/ui/link";
import { overUsual } from "@/features/runs/compare";
import { cellOf, type FailureGroup, jobsOf, MATRIX } from "@/features/runs/failures";
import { lostBefore } from "@/features/runs/fault";
import { tookOf } from "@/features/runs/names";
import { useSteps } from "@/features/runs/use-run";
import { useOverTime } from "@/lib/clock";
import { duration } from "@/lib/format";
import { later } from "@/lib/later";
import { jobHref } from "@/lib/routes";
import { askingOf, lookOf } from "@/lib/states";
import { ending } from "./error-panel";
import { FailureContext } from "./failure-context";
import { JobSummaries } from "./job-summaries";
import LastFault from "./last-fault";
import { OnGithub } from "./on-github";
import { PaneHead } from "./pane-head";
import { Rail } from "./rail";
import { Section } from "./section";

const ArtifactDialog = later(() => import("./artifact-dialog"));
const JobWait = dynamic(() => import("@/features/queue/job-wait").then((all) => all.JobWait));
/** A job that a worker takes at once has no reason to wait. */
const WAITS_AFTER_MS = 3_000;

export interface RunSummaryProps {
  run: Run;
  finished: boolean;
  pipeline: Loaded<Pipeline>;
  /** Null while they are read. */
  details: Loaded<RunDetails> | null;
  onReread: () => void;
  groups: FailureGroup[];
  onRerun: (job: Job) => void;
  onCancel: (job: Job) => void;
  onJob: (job: Job) => void;
}

/** What there is about a run as a whole: its jobs on one axis, what it stored, and the runs beside it. */
export default function RunSummary({ run, finished, pipeline: planned, details: answer, onReread, groups, onRerun, onCancel, onJob }: RunSummaryProps) {
  const pipeline = planned.ok ? planned.value : null;
  const details = answer?.ok ? answer.value : null;
  const { steps, want } = useSteps(details);
  const [artifact, setArtifact] = useState<Artifact | null>(null);
  const [filter, setFilter] = useState<Filter>("all");
  const [worst] = groups;
  const failed = finished && worst !== undefined && lookOf(worst.state) !== "infra";
  // While it waits for a person its time stands still, or a day of that would press the jobs flat.
  const still = finished || askingOf(run.jobs).length > 0;
  const many = run.jobs.length > 12;
  const queued = !finished && run.started_ms === null ? run.jobs.find(({ state }) => state === "queued") : undefined;
  const lost = queued ? lostBefore(queued) : null;
  const waits = useOverTime((now) => (now - run.queued_ms > WAITS_AFTER_MS ? 1 : 0), queued !== undefined) === 1;
  // Which jobs are open is chosen once, and not again with every state of a live run.
  const [first] = useState(() => (failed ? openAtFirst(run, worst.jobs[0]!.id, details !== null) : []));
  return (
    <>
      <PaneHead run={run} job={null} />
      {/* Beside the jobs this scrolls by itself, and nothing covers its top. `relative`: what is absolute in it, such as text for screen readers alone, would otherwise make the page around it scroll too. */}
      <div className="relative min-h-0 flex-1 md:overflow-y-auto md:[--sticky-top:0px]">
        {queued && waits ? (
          <Section id="waits" title={`Why ${queued.name} waits`}>
            {lost ? <LastFault attempt={lost} label="Its last fault" /> : null}
            <JobWait job={queued} tenant={run.repository.tenant} pipeline={pipeline} short />
          </Section>
        ) : null}
        {groups.length ? <Failures run={run} groups={groups} pipeline={pipeline} /> : null}
        {failed ? <FailureContext run={run} test={worst.reason?.test ?? null} details={details} unread={answer !== null && !answer.ok} /> : null}
        <Section id="jobs" title="Timeline" lead={<Slower run={run} />} legend={many ? null : <Legend />} aside={many ? <Filters jobs={run.jobs} filter={filter} onFilter={setFilter} /> : null}>
          <div className="border-t">
            <Jobs run={run} pipeline={pipeline} finished={still}>
              {(length) => (
                <Timeline
                  key={filter}
                  run={run}
                  pipeline={pipeline}
                  steps={steps}
                  filter={filter}
                  length={length}
                  live={!still && run.started_ms !== null}
                  open={first}
                  onOpen={(job) => job.attempt && job.terminal && want(job.attempt)}
                  onRerun={finished || run.jobs.some(({ terminal }) => terminal) ? onRerun : undefined}
                  onCancel={onCancel}
                  onLog={onJob}
                />
              )}
            </Jobs>
            {planned.ok ? null : <p className="px-(--gutter) py-2 text-xs text-muted-foreground">What each job needs could not be read. {planned.error.message}</p>}
          </div>
        </Section>
        <OnGithub checks={run.on_github} />
        <Rail run={run} details={details} failed={answer && !answer.ok ? answer.error : null} finished={finished} onRetry={onReread} onOpen={setArtifact} />
        {/* Last, because it comes later than the rest and would move what is under it. */}
        {details?.summaries.ok && details.summaries.value.jobs.length ? <JobSummaries run={run.id} jobs={details.summaries.value.jobs} /> : null}
      </div>
      {artifact ? <ArtifactDialog run={run.id} artifact={artifact} onClose={() => setArtifact(null)} /> : null}
    </>
  );
}

/** Each reason once, with the job to read about it. */
const Failures = ({ run, groups, pipeline }: { run: Run; groups: FailureGroup[]; pipeline: Pipeline | null }) => (
  <Section id="failures" title={groups.length === 1 ? "Why it failed" : `${groups.length} different failures`} className="border-b">
    <ul className="border-t">
      {groups.map((group) => (
        <li key={group.key}>
          <Link href={jobHref(run.id, group.jobs[0]!.id)} className="flex min-h-9 items-center gap-2.5 px-(--gutter) text-xs -outline-offset-2! transition-colors hover:bg-muted pointer-coarse:min-h-11">
            <StateGlyph state={group.state} size={12} label />
            <span className="max-w-[40%] shrink-0 truncate font-medium">{jobsOf(group, run.jobs)}</span>
            <span className="min-w-0 flex-1 truncate text-muted-foreground">{group.reason?.message?.trim().split("\n")[0] ?? ending(group, pipeline)}</span>
            {group.reason?.path ? <span className="max-w-[30%] shrink-0 truncate font-mono text-muted-foreground max-md:hidden">{`${group.reason.path.split("/").at(-1)}${group.reason.line === null ? "" : `:${group.reason.line}`}`}</span> : null}
          </Link>
        </li>
      ))}
    </ul>
  </Section>
);

/** The job itself, or the matrix it is a cell of. A job only with its steps: they would move the jobs under it when they come. */
function openAtFirst(run: Run, id: string, steps: boolean): string[] {
  const { group, values } = cellOf(run.jobs.find((job) => job.id === id)!.name);
  if (values !== null && run.jobs.filter((job) => cellOf(job.name).values !== null && cellOf(job.name).group === group).length >= MATRIX) return [`group/${group}`];
  return steps ? [id] : [];
}

/** Gives the timeline its length: of a run past its usual time it grows in few large steps, so that the bars seldom jump. */
function Jobs({ run, pipeline, finished, children }: { run: Run; pipeline: Pipeline | null; finished: boolean; children: (length: number) => React.ReactNode }) {
  const usual = run.usual_ms ?? 0;
  const took = tookOf(run) ?? Math.max(0, ...run.jobs.map(({ timestamps }) => (timestamps.terminal_ms ?? run.queued_ms) - run.queued_ms));
  const least = finished ? Math.max(usual, took, 1000) : usual || 30_000;
  const length = useOverTime((now) => {
    let length = least;
    if (finished) return length;
    const at = Math.max(0, now - run.queued_ms);
    const end = Math.max(at, ...[...forecast(run, pipeline, at).values()].map(({ to }) => to));
    while (length < end) length = Math.round(length * 1.25);
    return length;
  }, !finished);
  return children(length);
}

const LONG_WAIT_MS = 10_000;

/** Why a run took longer than usual, as far as it was measured: what waited, and which job was slower than it is. */
function Slower({ run }: { run: Run }) {
  const over = overUsual(tookOf(run), run.usual_ms);
  if (over === null) return null;
  const facts = new Map<string, { ms: number; said: (ms: string) => string }>();
  // The cells of a matrix are one job here, and the worst of them speaks for it.
  const add = (kind: string, name: string, ms: number, said: (who: string, ms: string) => string) => {
    const { group, values } = cellOf(name);
    if (ms > (facts.get(`${kind} ${group}`)?.ms ?? 0)) facts.set(`${kind} ${group}`, { ms, said: (long) => said(group, values === null ? long : `up to ${long}`) });
  };
  for (const { name, timestamps, usual_ms } of run.jobs) {
    const { queued_ms, leased_ms, terminal_ms } = timestamps;
    if (leased_ms === null || leased_ms < run.queued_ms) continue;
    const waited = queued_ms === null ? 0 : leased_ms - queued_ms;
    if (waited >= LONG_WAIT_MS) add("wait", name, waited, (who, long) => `${who} waited ${long} for a worker`);
    const slower = terminal_ms === null ? null : overUsual(terminal_ms - leased_ms, usual_ms);
    if (slower !== null) add("slow", name, slower, (who, long) => `${who} took ${long} longer`);
  }
  const said = [...facts.values()].sort((a, b) => b.ms - a.ms).slice(0, 2).map((fact) => fact.said(duration(fact.ms)));
  return (
    <>
      <span className="text-warn">{duration(over)} longer than usual</span>
      {said.length ? `: ${said.join(", ")}` : null}
    </>
  );
}

const Legend = () => (
  <span className="flex items-center gap-4">
    {(
      [
        ["dotted-line h-1", "Waiting"],
        ["h-1.5 rounded-sm bg-trace-dim", "Setup and caches"],
        ["h-1.5 rounded-sm bg-trace", "Steps"],
      ] as const
    ).map(([look, name]) => (
      <span key={name} className="flex items-center gap-1.5">
        <span className={`w-4 ${look}`} /> {name}
      </span>
    ))}
  </span>
);

const FILTERS: [Filter, string][] = [
  ["all", "All"],
  ["failed", "Failed"],
  ["running", "Running"],
  ["not-run", "Not run"],
];

function Filters({ jobs, filter, onFilter }: { jobs: Job[]; filter: Filter; onFilter: (filter: Filter) => void }) {
  return (
    <span role="group" aria-label="Which jobs" className="flex items-center gap-1">
      {FILTERS.map(([value, name]) => {
        const count = countOf(jobs, value);
        // A filter that would show nothing is only there while it is on.
        return count || filter === value ? (
          <button key={value} type="button" aria-pressed={filter === value} onClick={() => onFilter(value)} className="flex h-6 items-center gap-1.5 rounded-md px-2 text-muted-foreground transition-colors hover:text-foreground aria-pressed:bg-accent aria-pressed:text-foreground pointer-coarse:h-10">
            {name} <span className="text-faint">{count}</span>
          </button>
        ) : null;
      })}
    </span>
  );
}
