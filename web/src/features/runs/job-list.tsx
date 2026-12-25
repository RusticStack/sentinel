import { Link } from "@/ui/link";
import { useState } from "react";
import type { Loaded } from "@/api/loaded";
import type { Job, Pipeline, RunEvent } from "@/api/types";
import { bytes, duration, NONE, words } from "@/lib/format";
import { logHref } from "@/lib/routes";
import { Button, buttonLook } from "@/ui/button";
import { stateLabel } from "@/lib/states";
import { StateMark } from "@/ui/state";
import { useSeconds } from "@/ui/time";
import { busyFor, describe, segments, span, ticks, waitsFor } from "./timeline";
import { TimelineBar } from "./timeline-bar";

interface Actions {
  onRerun: (job: Job) => Promise<void>;
  onStop: (job: Job) => void;
}

const COLUMNS = "md:grid md:grid-cols-[minmax(0,14rem)_minmax(0,1fr)_5.5rem_10.5rem] md:gap-x-4";

/** Every job on one shared clock, so what ran together, what waited and what held the run up are one look away. */
export function JobList({ snapshot, pipeline, ...actions }: Actions & { snapshot: RunEvent; pipeline: Loaded<Pipeline> | null }) {
  const { run, finished } = snapshot;
  const now = useSeconds(!finished);
  const window = span(run, finished, now);
  return (
    <>
      <div className={`mt-3 border-b border-edge pb-1.5 text-small font-semibold text-quiet max-md:hidden ${COLUMNS}`} aria-hidden="true">
        <span>Job</span>
        <svg className="h-5 w-full overflow-visible" suppressHydrationWarning>
          {ticks(window.to - window.from).map(({ at, label }) => (
            <text key={at} x={`${(100 * at) / (window.to - window.from)}%`} y="14" textAnchor="middle" fill="currentColor" className="text-small font-normal">
              {label}
            </text>
          ))}
        </svg>
        <span className="text-right">Time</span>
      </div>
      <ul>
        {run.jobs.map((job) => (
          <JobRow key={job.id} job={job} snapshot={snapshot} pipeline={pipeline} window={window} now={now} {...actions} />
        ))}
      </ul>
      {pipeline && !pipeline.ok ? (
        <p className="mt-2 text-small text-quiet">What each job needs could not be read: {pipeline.error.message}</p>
      ) : null}
    </>
  );
}

function JobRow({
  job,
  snapshot: { run },
  pipeline,
  window,
  now,
  onRerun,
  onStop,
}: Actions & { job: Job; snapshot: RunEvent; pipeline: Loaded<Pipeline> | null; window: { from: number; to: number }; now: number }) {
  const [starting, setStarting] = useState(false);
  const parts = segments(job.timestamps, now);
  const plan = pipeline?.ok ? pipeline.value : null;
  const spec = plan?.jobs.find(({ name }) => name === job.name);
  const waits = waitsFor(job, run, plan);
  const busy = busyFor(job.timestamps, now);
  const outputs = Object.entries(job.outputs);
  return (
    <li className={`border-b border-line py-2.5 ${COLUMNS} md:grid-rows-[auto_1fr] md:items-start`}>
      <div className="min-w-0 md:row-span-2">
        <h3 className="flex items-start gap-2 font-semibold">
          <StateMark state={job.state} className="mt-[0.1875rem] size-4" />
          <span className="min-w-0 break-words">{job.name}</span>
        </h3>
        <p className="pl-6 text-small text-quiet">
          {stateLabel(job.state)}
          {job.failure_class ? `: ${words(job.failure_class)}` : null}
          {job.cancel_requested && !job.terminal ? ", canceling" : null}
          {waits.length ? `: ${waits.join(", ")}` : null}
          {job.lock_wait && !job.terminal ? `, waiting for the lock ${job.lock_wait}` : null}
        </p>
      </div>
      <div className="mt-2 md:mt-0.5" suppressHydrationWarning>
        <TimelineBar parts={parts} state={job.state} window={window} />
        <p className="sr-only" suppressHydrationWarning>
          {describe(parts)}
        </p>
      </div>
      <p className="mt-1 text-small md:mt-0 md:text-right md:text-body" suppressHydrationWarning>
        <span className="text-quiet md:sr-only">Ran for </span>
        {busy === null ? NONE : duration(busy)}
      </p>
      <div className="mt-2 flex gap-3 md:mt-0 md:min-h-8 md:justify-end">
        {job.attempt ? (
          <Link href={logHref(run.id, job.attempt)} className={buttonLook()}>
            Log<span className="sr-only"> of {job.name}</span>
          </Link>
        ) : null}
        {/* A skipped job runs on its own once the job that held it up passes. */}
        {job.state === "skipped" ? null : job.terminal ? (
          <Button
            busy={starting}
            onClick={async () => {
              setStarting(true);
              await onRerun(job);
              setStarting(false);
            }}
          >
            {starting ? "Starting…" : "Run again"}
            <span className="sr-only"> {job.name}</span>
          </Button>
        ) : (
          <Button disabled={job.cancel_requested} onClick={() => onStop(job)}>
            Cancel<span className="sr-only"> {job.name}</span>
          </Button>
        )}
      </div>
      {spec || outputs.length ? (
        <details className="mt-1 md:col-start-2 md:-mt-2">
          <summary className="w-max text-small text-quiet hover:text-ink">
            {outputs.length ? "Setup and outputs" : "Setup"}
            <span className="sr-only"> of {job.name}</span>
          </summary>
          <dl className="mt-2 grid gap-x-6 gap-y-2 text-small sm:grid-cols-[max-content_minmax(0,1fr)]">
            {spec ? (
              <>
                <dt className="text-quiet">Needs</dt>
                <dd>{spec.needs.join(", ") || "No other job"}</dd>
                <dt className="text-quiet">Machine</dt>
                <dd>
                  {spec.cpu_millis / 1000} CPU, {bytes(spec.memory_bytes)} memory
                </dd>
                <dt className="text-quiet">Image</dt>
                <dd className="font-mono break-all">{spec.image}</dd>
                <dt className="text-quiet">Steps</dt>
                <dd>{spec.steps.map(({ id, timeout_secs }) => `${id} (up to ${duration(timeout_secs * 1000)})`).join(", ")}</dd>
              </>
            ) : null}
            {outputs.map(([name, value]) => (
              <div key={name} className="contents">
                <dt className="text-quiet">Output {name}</dt>
                <dd className="font-mono break-all whitespace-pre-wrap">{value}</dd>
              </div>
            ))}
          </dl>
        </details>
      ) : null}
    </li>
  );
}
