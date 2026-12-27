"use client";
import { useRouter } from "next/navigation";
import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import type { RunDetails } from "@/api/aggregate";
import { explain, post } from "@/api/browser";
import type { Loaded } from "@/api/loaded";
import type { Artifact, Job, Pipeline, Rerun, Run, RunEvent } from "@/api/types";
import { going } from "@/components/shell/going";
import { useShortcut } from "@/components/shell/keys";
import { TopBar } from "@/components/shell/top-bar";
import { forecast } from "@/components/time/forecast";
import type { Filter } from "@/components/time/rows";
import { countOf } from "@/components/time/rows";
import { Timeline } from "@/components/time/timeline";
import { Button } from "@/components/ui/button";
import { RotateCcwIcon } from "@/components/ui/icons";
import { Kbd } from "@/components/ui/kbd";
import { overUsual } from "@/features/runs/compare";
import type { Excerpt } from "@/features/runs/excerpt";
import { cellOf, failureGroups, MATRIX } from "@/features/runs/failures";
import { placeOf, refOf, titleOf, tookOf } from "@/features/runs/names";
import type { Tail } from "@/features/runs/tail";
import { type RunLink, useFreshDetails, useRun, useSteps } from "@/features/runs/use-run";
import { useOverTime } from "@/lib/clock";
import { duration } from "@/lib/format";
import { logHref, runsHref } from "@/lib/routes";
import { isFailure, lookOf, stateLabel } from "@/lib/states";
import { cn } from "@/lib/utils";
import { say, toast } from "@/ui/toast";
import { FailureContext } from "./failure-context";
import { FailurePanel, Failures } from "./failure-panel";
import { InfraNote } from "./infra-note";
import { LiveJobs } from "./live-jobs";
import { Rail } from "./rail";
import { RunHeader } from "./run-header";
import { Section } from "./section";

const Confirm = lazy(() => import("@/ui/confirm"));
const ArtifactDialog = lazy(() => import("./artifact-dialog"));

/** What the server had in time is in `now`; what it had not comes after the page, in `later`. */
export interface Late<T> {
  now: T | null;
  later: Promise<T> | null;
}

function useLate<T>({ now, later }: Late<T>): T | null {
  const [came, setCame] = useState(now);
  useEffect(() => {
    let shown = true;
    void later?.then((value) => shown && setCame(value));
    return () => {
      shown = false;
    };
  }, [later]);
  return came;
}

type Question = { ask: "cancel"; job: Job | null } | { ask: "rerun" };

export function RunView({ initial, details: late, excerpt: lateExcerpt, tails }: { initial: RunEvent; details: Late<Loaded<RunDetails>>; /** The lines around the first failure. */ excerpt: (Late<{ lines: Excerpt | null }> & { of: string }) | null; /** The ends of the logs of the jobs that run, by attempt. */ tails: Record<string, Tail> }) {
  const router = useRouter();
  const { snapshot, link, reopen } = useRun(initial);
  const { run, finished } = snapshot;
  const { fresh, reread } = useFreshDetails(run);
  const first = useLate(late);
  const answer = fresh ?? first;
  const details = answer?.ok ? answer.value : null;
  const { steps, want } = useSteps(details);
  const [question, setQuestion] = useState<Question | null>(null);
  const [artifact, setArtifact] = useState<Artifact | null>(null);
  const [filter, setFilter] = useState<Filter>("all");
  const jobs = useRef<HTMLDivElement>(null);
  const band = useRef<HTMLDivElement>(null);

  const label = stateLabel(run.state);
  const title = titleOf(run);
  const groups = useMemo(() => (finished ? failureGroups(run.jobs) : []), [finished, run.jobs]);
  const look = lookOf(run.state);
  const failed = finished && (look === "failed" || look === "timed-out") && groups.length > 0;
  const [worst] = groups;
  const [chosen, choose] = useState<string | null>(null);
  const group = groups.find(({ key }) => key === chosen) ?? worst;
  const pipeline = details?.pipeline.ok ? details.pipeline.value : null;

  useEffect(() => {
    document.title = `${label}: ${title} | Sentinel`;
  }, [label, title]);
  // The page changes in many small places as a run goes on; only its result is worth interrupting for.
  useEffect(() => {
    if (finished && !initial.finished) say(`The run has finished: ${label}.`);
  }, [finished, initial.finished, label]);

  async function rerunFailed() {
    const result = await post<Rerun>(`/api/v1/runs/${run.id}/rerun`, { jobs: "failed" });
    if (!result.ok) return toast("failed", `Nothing was run again. ${explain(result.error)}`);
    const again = result.value.jobs.length;
    toast("done", again === 1 ? `${run.jobs.find(({ id }) => id === result.value.jobs[0]!.id)?.name ?? "The job"} runs again.` : `${again} jobs run again.`);
    reopen();
  }
  async function rerun(job: Job) {
    const result = await post(`/api/v1/jobs/${job.id}/rerun`);
    if (!result.ok) return toast("failed", `${job.name} was not run again. ${explain(result.error)}`);
    toast("done", `${job.name} runs again.`);
    reopen();
  }
  async function confirmed(): Promise<string | null> {
    if (!question) return null;
    if (question.ask === "rerun") {
      await rerunFailed();
      return null;
    }
    const result = await post(question.job ? `/api/v1/jobs/${question.job.id}/cancel` : `/api/v1/runs/${run.id}/cancel`);
    if (!result.ok) return explain(result.error);
    toast("done", "Canceling. Work that has started is being stopped.");
    return null;
  }
  const openLog = (attempt: string, seq: number | null) => {
    going();
    router.push(logHref(run.id, attempt, seq === null ? undefined : { seq }));
  };

  // Only of the attempt it was read for: after another run of the job the panel reads its own.
  const given = useLate(lateExcerpt ?? { now: null, later: null });
  const lines = !group?.reason ? (group?.pending ? undefined : null) : lateExcerpt && lateExcerpt.of === group.reason.attempt ? (given ? given.lines : undefined) : "own";

  const again = finished && groups.length > 0;
  // A key is pressed by accident more easily than a button, and what is on a branch may deploy.
  useShortcut("r", "Run failed jobs again", () => (run.pr === null ? setQuestion({ ask: "rerun" }) : void rerunFailed()), { on: again });
  const worstJob = group?.jobs[0] ?? firstFailed(run.jobs);
  useShortcut("e", "Open the error in the log", () => openLog(worstJob!.attempt!, worstJob!.logSeq), { on: Boolean(worstJob?.attempt) });

  const many = run.jobs.length > 12;
  // Whoever saw it end still has the last lines before them.
  const watched = !finished || !initial.finished;
  const stale = typeof link === "object" || link === "offline" || link === "busy";
  return (
    <div data-stale={!finished && stale ? "" : undefined} className="flex flex-1 flex-col">
      <TopBar trail={[{ label: "Runs", href: runsHref() }, { label: placeOf(run), href: runsHref({ repository: placeOf(run) }) }]} page={refOf(run)}>
        {again ? (
          <Button size="sm" onClick={() => void rerunFailed()} aria-keyshortcuts="r">
            <RotateCcwIcon className="size-3.5 sm:hidden" />
            <span className="max-sm:sr-only">Run failed jobs again</span>
            <Kbd className="-mr-1 ml-0.5">R</Kbd>
          </Button>
        ) : null}
        {finished ? null : (
          <Button size="sm" disabled={run.cancel_requested} onClick={() => setQuestion({ ask: "cancel", job: null })}>
            {run.cancel_requested ? "Canceling…" : "Cancel run"}
          </Button>
        )}
      </TopBar>

      <div ref={band} className={cn("scroll-mt-14 border-b", failed ? "border-fail-line bg-fail-tint" : finished && look === "passed" ? "bg-pass-tint" : "")}>
        <RunHeader run={run} finished={finished} />
        <LinkNotice link={link} finished={finished} />
        {failed ? (
          <FailurePanel run={run} group={group!} pipeline={pipeline} excerpt={lines} />
        ) : finished && groups.length ? (
          <InfraNote run={run.id} group={worst!} />
        ) : null}
      </div>

      {watched && !failed ? <LiveJobs run={run} pipeline={pipeline} tails={tails} /> : null}

      <div className="grid flex-1 grid-cols-[minmax(0,1fr)] max-xl:content-start xl:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="min-w-0 xl:pb-10">
          {failed ? <FailureContext key={group!.key} run={run} test={group!.reason?.test ?? null} details={details} unread={answer !== null && !answer.ok} /> : null}
          {failed && groups.length > 1 ? (
            <Failures
              run={run}
              groups={groups}
              chosen={group!}
              pipeline={pipeline}
              onChoose={(key) => {
                choose(key);
                band.current?.scrollIntoView({ block: "nearest" });
              }}
              onShowFailed={() => {
                setFilter("failed");
                jobs.current?.scrollIntoView({ block: "start" });
              }}
            />
          ) : null}
          <Section ref={jobs} className="scroll-mt-14" id="jobs" title="Jobs" lead={<Slower run={run} />} legend={many ? null : <Legend />} aside={many ? <Filters jobs={run.jobs} filter={filter} onFilter={setFilter} /> : null}>
            <div className="border-t">
              <Jobs run={run} pipeline={pipeline} finished={finished}>
                {(length) => (
                  <Timeline
                    key={filter}
                    run={run}
                    pipeline={pipeline}
                    steps={steps}
                    filter={filter}
                    length={length}
                    live={!finished && run.started_ms !== null}
                    open={failed ? openAtFirst(run, worst!.jobs[0]!.id, details !== null) : []}
                    onOpen={(job) => job.attempt && job.terminal && want(job.attempt)}
                    onRerun={finished || run.jobs.some(({ terminal }) => terminal) ? (job) => void rerun(job) : undefined}
                    onCancel={(job) => setQuestion({ ask: "cancel", job })}
                    onLog={(job) => openLog(job.attempt!, job.failure?.log_seq ?? null)}
                  />
                )}
              </Jobs>
              {details && !details.pipeline.ok ? <p className="px-(--gutter) py-2 text-xs text-muted-foreground">What each job needs could not be read. {details.pipeline.error.message}</p> : null}
            </div>
          </Section>
        </div>
        <Rail run={run} details={details} failed={answer && !answer.ok ? answer.error : null} finished={finished} onRetry={reread} onOpen={setArtifact} />
      </div>

      <Suspense fallback={null}>
        {question ? (
          <Confirm
            title={question.ask === "rerun" ? "Run the failed jobs again?" : question.job ? `Cancel ${question.job.name}?` : "Cancel this run?"}
            action={question.ask === "rerun" ? "Run failed jobs again" : question.job ? "Cancel job" : "Cancel run"}
            keep={question.ask === "rerun" ? "Not now" : "Keep running"}
            onConfirm={confirmed}
            onClose={() => setQuestion(null)}
          >
            <p>
              {question.ask === "rerun"
                ? "This run belongs to a branch. Jobs that were skipped because of a failure, such as a deployment, run after the ones they need."
                : `${question.job ? "The job is stopped, and jobs that need it will not run." : "Every unfinished job is stopped."} What they wrote to their logs stays.`}
            </p>
          </Confirm>
        ) : null}
        {artifact ? <ArtifactDialog run={run.id} artifact={artifact} onClose={() => setArtifact(null)} /> : null}
      </Suspense>
    </div>
  );
}

/** Of a run that goes on: the first job that has failed already. */
function firstFailed(jobs: Job[]) {
  const failed = jobs.find(({ state }) => isFailure(state));
  return failed && { attempt: failed.attempt, logSeq: failed.failure?.log_seq ?? null };
}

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

function LinkNotice({ link, finished }: { link: RunLink; finished: boolean }) {
  let text = "";
  if (typeof link === "object") {
    text = link.refused.status === 401 ? "Updates have stopped: your session has ended. Reload the page to sign in again." : `Updates have stopped: ${link.refused.message}.`;
  } else if (!finished && link === "busy") text = "The controller is busy. Updates continue on their own.";
  else if (!finished && link === "offline") text = "The controller does not answer. Connecting again; what you see may be out of date.";
  return (
    <p role="status" className="px-(--gutter) pb-3 text-xs text-warn empty:hidden md:pl-[calc(var(--gutter)+1.5rem)]">
      {text}
    </p>
  );
}
