"use client";
import type { Route } from "next";
import dynamic from "next/dynamic";
import { usePathname, useSearchParams } from "next/navigation";
import { type MouseEvent, type ReactNode, useCallback, useEffect, useMemo, useState } from "react";
import type { Opened, RunDetails } from "@/api/aggregate";
import { explain, post } from "@/api/browser";
import type { Loaded } from "@/api/loaded";
import type { Approvals as Open, Job, Pipeline, Rerun, RunEvent } from "@/api/types";
import { say, toast } from "@/components/form/messages";
import { useShortcut } from "@/components/shell/keys";
import { TopBar } from "@/components/shell/top-bar";
import { NotLive } from "@/components/time/elapsed";
import { Button, buttonVariants } from "@/components/ui/button";
import { DownloadIcon, EllipsisIcon, RotateCcwIcon } from "@/components/ui/icons";
import { Kbd } from "@/components/ui/kbd";
import { MenuButton, type MenuEntry } from "@/components/ui/menu-button";
import type { LogLook } from "@/features/logs/store";
import { failureGroups } from "@/features/runs/failures";
import { placeOf, titleOf } from "@/features/runs/names";
import { type RunLink, useDetails, useOpened, useRun } from "@/features/runs/use-run";
import { later } from "@/lib/later";
import { jobHref, repositoryHref, runTextHref } from "@/lib/routes";
import { isFailure, lookOf, stateLabel } from "@/lib/states";
import { cn } from "@/lib/utils";
import type { Late } from "@/server/late";
import { Approvals } from "./approvals";
import { JobColumn } from "./job-column";
import { JobPane } from "./job-pane";
import { Choose } from "./pane-head";
import { RunHeader } from "./run-header";

const Confirm = later(() => import("@/components/form/confirm"));
// Whoever comes for an error does not wait for the charts.
const RunSummary = dynamic(() => import("./run-summary"));

type Question = { ask: "cancel"; job: Job | null } | { ask: "rerun"; jobs: "failed" | "all" };

export interface RunViewProps {
  initial: RunEvent;
  pipeline: Loaded<Pipeline>;
  /** The job that the server opened. Null: the summary. */
  first: Opened | null;
  asks: Loaded<Open> | null;
  /** Null where the summary was not asked for. */
  details: Late<Loaded<RunDetails>> | null;
  look: LogLook;
  search: string;
  nonce: string | undefined;
}

/** A run: its head, its jobs, and one of them with its log, or the summary. */
export function RunView({ initial, pipeline: planned, first, asks, details: given, look, search, nonce }: RunViewProps) {
  const { snapshot, link, reopen } = useRun(initial);
  const { run, finished } = snapshot;
  const pipeline = planned.ok ? planned.value : null;
  const [question, setQuestion] = useState<Question | null>(null);

  // The address says what is open. `/runs/{id}` alone is what the server chose, and stays that while the run goes on.
  const [, , , kind, named] = usePathname().split("/");
  const asked = useSearchParams().get("attempt");
  const job = kind === "summary" ? null : (run.jobs.find(({ id }) => id === (kind === "jobs" ? named : first?.job)) ?? null);
  const attempt = asked ?? job?.attempt ?? null;
  const { opened, fault, want, retry } = useOpened(run, first, job, attempt);
  const { details, reread } = useDetails(run, given, job === null);

  const choose = useCallback((href: Route) => {
    if (href !== location.pathname + location.search) history.pushState(null, "", href);
  }, []);
  /** A link to another part of this run needs nothing from the server that is not read here. */
  function follow(event: MouseEvent) {
    const link = (event.target as Element).closest<HTMLAnchorElement>("a[href]");
    if (!link || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || link.hash || link.target || link.hasAttribute("download") || link.origin !== location.origin) return;
    if (!new RegExp(`^/runs/${run.id}/(jobs/[^/]+|summary)$`).test(link.pathname)) return;
    event.preventDefault();
    choose((link.pathname + link.search) as Route);
  }

  const label = stateLabel(run.state);
  const title = titleOf(run);
  const groups = useMemo(() => failureGroups(run.jobs), [run.jobs]);
  useEffect(() => {
    document.title = `${label}: ${title} | Sentinel`;
  }, [label, title]);
  // The page changes in many small places as a run goes on; only its result is worth interrupting for.
  useEffect(() => {
    if (finished && !initial.finished) say(`The run has finished: ${label}.`);
  }, [finished, initial.finished, label]);

  async function rerunJobs(jobs: "failed" | "all") {
    const result = await post<Rerun>(`/api/v1/runs/${run.id}/rerun`, { jobs });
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
      await rerunJobs(question.jobs);
      return null;
    }
    const result = await post(question.job ? `/api/v1/jobs/${question.job.id}/cancel` : `/api/v1/runs/${run.id}/cancel`);
    if (!result.ok) return explain(result.error);
    toast("done", "Canceling. Work that has started is being stopped.");
    return null;
  }

  const again = finished && groups.some(({ state }) => isFailure(state));
  // Without the jobs that were canceled it would be a part of the run.
  const whole = finished && run.state !== "skipped" && !run.jobs.some(({ cancel_requested }) => cancel_requested);
  // A key is pressed by accident more easily than a button, and what is on a branch may deploy.
  useShortcut("r", "Run failed jobs again", () => (run.pr === null ? setQuestion({ ask: "rerun", jobs: "failed" }) : void rerunJobs("failed")), { on: again });
  const worst = groups[0]?.jobs[0];
  // Where a failed job is open, the key belongs to its log.
  useShortcut("e", "Open the error", () => choose(jobHref(run.id, worst!.id)), { on: worst !== undefined && !opened?.error });

  // The button above does the same.
  const alone = again && job !== null && isFailure(job.state) && run.jobs.filter(({ state }) => isFailure(state)).length === 1;
  const all = () => setQuestion({ ask: "rerun", jobs: "all" });
  const more: MenuEntry[] = [
    ...(run.jobs.some(({ attempt }) => attempt) ? [{ label: "Download all logs", icon: <DownloadIcon />, onSelect: () => location.assign(runTextHref(run.id)) }] : []),
    ...(again && whole ? [{ label: "Run all jobs again", icon: <RotateCcwIcon />, onSelect: all }] : []),
  ];
  const stale = "refused" in link || link.since !== null;
  return (
    <Choose value={choose}>
      {/* biome-ignore lint/a11y/noStaticElementInteractions lint/a11y/useKeyWithClickEvents: links inside it are followed */}
      <div data-wide data-stale={!finished && stale ? "" : undefined} onClickCapture={follow} className="flex flex-col md:h-[calc(100dvh-1rem)] md:min-h-120">
        <TopBar trail={[{ label: placeOf(run), href: repositoryHref(run.repo) }]} page={`#${run.number}`}>
          {again ? (
            <Button size="sm" onClick={() => void rerunJobs("failed")} aria-keyshortcuts="r">
              <span className="sm:hidden">Run again</span>
              <span className="max-sm:hidden">Run failed jobs again</span>
              <Kbd className="-mr-1 ml-0.5">R</Kbd>
            </Button>
          ) : whole ? (
            <Button size="sm" onClick={all}>
              Run again
            </Button>
          ) : null}
          {finished ? null : (
            <Button size="sm" disabled={run.cancel_requested} onClick={() => setQuestion({ ask: "cancel", job: null })}>
              {run.cancel_requested ? "Canceling…" : "Cancel run"}
            </Button>
          )}
          {more.length ? (
            <MenuButton items={more} aria-label="More" className={buttonVariants({ variant: "ghost", size: "icon-sm" })}>
              <EllipsisIcon className="size-4" />
            </MenuButton>
          ) : null}
        </TopBar>
        <div className={cn("shrink-0 border-b", finished && lookOf(run.state) === "passed" ? "bg-pass-tint" : "")}>
          <RunHeader run={run} pipeline={pipeline} finished={finished} notice={outage(link, finished)} />
        </div>
        <Approvals run={run} first={asks} />
        <div className="flex min-h-0 flex-1">
          <JobColumn run={run} job={job} onNear={want} />
          <section aria-label={job?.name ?? "Summary"} className="flex min-w-0 flex-1 flex-col">
            {job ? (
              <JobPane key={job.id} run={run} job={job} attempt={attempt} pipeline={pipeline} opened={opened} fault={fault} onRetry={retry} onRerun={alone ? null : () => void rerun(job)} onCancel={() => setQuestion({ ask: "cancel", job })} look={look} search={opened === first ? search : ""} nonce={nonce} />
            ) : (
              <RunSummary run={run} finished={finished} pipeline={planned} details={details} onReread={reread} groups={groups} onRerun={(which) => void rerun(which)} onCancel={(which) => setQuestion({ ask: "cancel", job: which })} onJob={(which) => choose(jobHref(run.id, which.id))} />
            )}
          </section>
        </div>
        {question ? (
          <Confirm
            title={question.ask === "rerun" ? (question.jobs === "all" ? "Run every job again?" : "Run the failed jobs again?") : question.job ? `Cancel ${question.job.name}?` : "Cancel this run?"}
            action={question.ask === "rerun" ? (question.jobs === "all" ? "Run again" : "Run failed jobs again") : question.job ? "Cancel job" : "Cancel run"}
            keep={question.ask === "rerun" ? "Not now" : "Keep running"}
            onConfirm={confirmed}
            onClose={() => setQuestion(null)}
          >
            <p>
              {question.ask === "rerun" && question.jobs === "all"
                ? "The same commit, pipeline and inputs. What the jobs did outside, such as a deployment, they do again."
                : question.ask === "rerun"
                ? "This run belongs to a branch. Jobs that were skipped because of a failure, such as a deployment, run after the ones they need."
                : `${question.job ? "The job is stopped, and jobs that need it will not run." : "Every unfinished job is stopped."} What they wrote to their logs stays.`}
            </p>
          </Confirm>
        ) : null}
      </div>
    </Choose>
  );
}

/** Why the page may be out of date. Null while it is not. */
function outage(link: RunLink, finished: boolean): ReactNode {
  if ("refused" in link) return link.refused.status === 401 ? "Updates have stopped: your session has ended. Reload the page to sign in again." : `Updates have stopped: ${link.refused.message}.`;
  if (finished || link.since === null) return null;
  return <NotLive since={link.since} busy={link.state === "busy"} />;
}
