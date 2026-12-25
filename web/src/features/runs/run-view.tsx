"use client";
import { Link } from "@/ui/link";
import { type ComponentProps, lazy, type ReactNode, Suspense, use, useEffect, useState } from "react";
import type { RunDetails } from "@/api/aggregate";
import { explain, post } from "@/api/browser";
import type { Fault, Loaded } from "@/api/loaded";
import type { Job, RunSnapshot } from "@/api/types";
import { duration, refName, shortId, shortSha, words } from "@/lib/format";
import { feedHref } from "@/lib/routes";
import { Button } from "@/ui/button";
import { Problem, Skeleton } from "@/ui/load";
import { StateMark, stateLabel } from "@/ui/state";
import { Ago, useSeconds } from "@/ui/time";
import { say, toast } from "@/ui/toast";
import { Artifacts } from "./artifacts";
import { Caches } from "./caches";
import { Failures } from "./failures";
import { JobList } from "./job-list";
import { span } from "./timeline";
import { type RunLink, useFreshDetails, useRun } from "./use-run";

const Confirm = lazy(() => import("@/ui/confirm"));

export function RunView({ initial, details }: { initial: RunSnapshot; details: Promise<Loaded<RunDetails>> }) {
  const { snapshot, link, reopen } = useRun(initial);
  const { run, finished } = snapshot;
  const { fresh, reread } = useFreshDetails(run);
  const [stopping, setStopping] = useState<"run" | Job | null>(null);
  const number = shortId(run.id).slice(4);
  const label = stateLabel(run.state);

  useEffect(() => {
    document.title = `${label}: run ${number} | Sentinel`;
  }, [label, number]);
  // The page changes in many small places as a run goes on; only its result is worth interrupting for.
  useEffect(() => {
    if (finished && !initial.finished) say(`The run has finished: ${label}.`);
  }, [finished, initial.finished, label]);

  async function rerun(job: Job) {
    const result = await post(`/api/v1/jobs/${job.id}/rerun`);
    if (!result.ok) return toast("failed", `${job.name} was not run again. ${explain(result.error)}`);
    toast("done", `${job.name} is running again.`);
    reopen();
  }

  async function stop(): Promise<string | null> {
    if (!stopping) return null;
    const result = await post(stopping === "run" ? `/api/v1/runs/${run.id}/cancel` : `/api/v1/jobs/${stopping.id}/cancel`);
    if (!result.ok) return explain(result.error);
    toast("done", "Canceling. Work that has started is being stopped.");
    return null;
  }

  const part = (fallback: ReactNode, children: (details: RunDetails) => ReactNode, failed?: (fault: Fault) => ReactNode) => (
    <Suspense fallback={fallback}>
      <Part initial={details} fresh={fresh} failed={failed}>
        {children}
      </Part>
    </Suspense>
  );

  return (
    <main id="main" className="mx-auto max-w-page space-y-8 px-4 lg:px-6 py-6">
      <header>
        <nav aria-label="Breadcrumb" className="min-h-6 text-small text-quiet">
          <Link href="/" className="underline">
            Runs
          </Link>
          {part(null, ({ origin }) =>
            origin.ok ? (
              <>
                <span aria-hidden="true"> / </span>
                <Link href={feedHref({ repo: `${origin.value.tenant}/${origin.value.repository}` })} className="underline">
                  {origin.value.tenant}/{origin.value.repository}
                </Link>
              </>
            ) : (
              <span> (the repository's name could not be read)</span>
            ),
          )}
        </nav>
        <div className="mt-2 flex flex-wrap items-center gap-x-6 gap-y-3">
          <h1 className="flex min-w-0 items-center gap-3 text-title">
            <StateMark state={run.state} className="size-7" />
            <Headline snapshot={snapshot} />
          </h1>
          {finished ? null : (
            <Button className="ml-auto" disabled={run.cancel_requested} onClick={() => setStopping("run")}>
              {run.cancel_requested ? "Canceling…" : "Cancel run"}
            </Button>
          )}
        </div>
        <dl className="mt-4 flex flex-wrap gap-x-8 gap-y-3">
          {part(<Fact label="Branch">…</Fact>, ({ source }) =>
            !source.ok ? (
              <Fact label="Branch">Could not be read</Fact>
            ) : source.value.pr !== null ? (
              <Fact label="Pull request">#{source.value.pr}</Fact>
            ) : (
              <Fact label="Branch">{source.value.ref === null ? "Unknown" : refName(source.value.ref)}</Fact>
            ),
          )}
          <Fact label="Commit">
            <code title={run.sha} className="font-mono text-small">
              {shortSha(run.sha)}
            </code>
          </Fact>
          <Fact label="Trigger">{run.trigger ? words(run.trigger) : "Unknown"}</Fact>
          {run.actor ? <Fact label="Started by">{run.actor.display_name ?? shortId(run.actor.user_id)}</Fact> : null}
          <Fact label="Started">
            <Ago ms={run.created_ms} />
          </Fact>
          <Fact label="Run">
            <code className="font-mono text-small">{number}</code>
          </Fact>
        </dl>
        <LinkNotice link={link} finished={finished} keepLine={!initial.finished} />
      </header>

      {part(
        run.jobs.some(({ state }) => state === "failed") ? <Skeleton className="h-48" label="Reading why it failed" /> : null,
        ({ failures, omitted }) => (
          <Failures run={run.id} failures={failures} omitted={omitted} onRetry={reread} />
        ),
        (error) => (
          <Problem fault={error} what="this run's failures, artifacts and caches" onRetry={reread} />
        ),
      )}

      <section aria-labelledby="jobs">
        <h2 id="jobs" className="text-lead">
          Jobs
        </h2>
        <Jobs initial={details} fresh={fresh} snapshot={snapshot} onRerun={rerun} onStop={setStopping} />
      </section>

      {part(<Skeleton className="h-28" label="Reading artifacts" />, ({ artifacts }) => (
        <Artifacts run={run.id} artifacts={artifacts} finished={finished} onRetry={reread} />
      ))}
      {part(null, ({ caches }) => <Caches jobs={caches} onRetry={reread} />)}

      <Suspense fallback={null}>
        {stopping ? (
          <Confirm
            title={stopping === "run" ? "Cancel this run?" : `Cancel ${stopping.name}?`}
            action={stopping === "run" ? "Cancel run" : "Cancel job"}
            keep="Keep running"
            onConfirm={stop}
            onClose={() => setStopping(null)}
          >
            <p>
              {stopping === "run" ? "Every unfinished job is stopped." : "The job is stopped, and jobs that need it will not run."} What
              they wrote to their logs stays.
            </p>
          </Confirm>
        ) : null}
      </Suspense>
    </main>
  );
}

/**
 * The jobs, with their plan once it is there. Not through Suspense like the other parts: that would swap the list for
 * a new one when the plan arrives, under the pointer of somebody about to press a button in it. The plan is kept here
 * and not in `RunView`, whose update would make React drop the parts that are still streaming in.
 */
function Jobs({
  initial,
  fresh,
  ...rest
}: Omit<ComponentProps<typeof JobList>, "pipeline"> & { initial: Promise<Loaded<RunDetails>>; fresh: Loaded<RunDetails> | null }) {
  const [first, setFirst] = useState<Loaded<RunDetails> | null>(null);
  useEffect(() => {
    let shown = true;
    void initial.then((details) => shown && setFirst(details));
    return () => {
      shown = false;
    };
  }, [initial]);
  const details = fresh ?? first;
  return <JobList {...rest} pipeline={details?.ok ? details.value.pipeline : null} />;
}

function Part({
  initial,
  fresh,
  failed,
  children,
}: {
  initial: Promise<Loaded<RunDetails>>;
  fresh: Loaded<RunDetails> | null;
  /** Shown when none of the details could be read; one part of the page says so for all. */
  failed?: (fault: Fault) => ReactNode;
  children: (details: RunDetails) => ReactNode;
}) {
  const details = fresh ?? use(initial);
  if (details.ok) return children(details.value);
  return failed?.(details.error) ?? null;
}

function Headline({ snapshot: { run, finished } }: { snapshot: RunSnapshot }) {
  const now = useSeconds(!finished);
  const { from, to } = span(run, finished, now);
  const began = run.jobs.some(({ timestamps }) => timestamps.leased_ms !== null);
  return (
    <span suppressHydrationWarning>
      {stateLabel(run.state)}
      {began ? ` ${finished ? "after" : "for"} ${duration(to - from)}` : null}
    </span>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-small text-quiet">{label}</dt>
      <dd className="break-words">{children}</dd>
    </div>
  );
}

/** On a run that is watched it keeps its line even when empty, so a short outage does not move the page. */
function LinkNotice({ link, finished, keepLine }: { link: RunLink; finished: boolean; keepLine: boolean }) {
  let text = "";
  if (typeof link === "object") {
    text =
      link.refused.status === 401
        ? "Updates have stopped: your session has ended. Reload the page to sign in again."
        : `Updates have stopped: ${link.refused.message}.`;
  } else if (!finished && link === "busy") text = "The controller is busy. Updates continue on their own.";
  else if (!finished && link === "offline") text = "The controller does not answer. Retrying; what you see may be out of date.";
  return (
    <p role="status" className={`text-warn ${keepLine || text ? "mt-2 -mb-4 min-h-6" : ""}`}>
      {text}
    </p>
  );
}
