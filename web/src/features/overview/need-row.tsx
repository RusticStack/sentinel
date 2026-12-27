"use client";
import type { ReactNode } from "react";
import { useState } from "react";
import { explain, post } from "@/api/browser";
import type { Rerun, RunSummary } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { toast } from "@/components/form/messages";
import { StateGlyph } from "@/components/state";
import { Ago, Elapsed } from "@/components/time/elapsed";
import { lanesOf } from "@/components/time/lanes";
import { RunShape } from "@/components/time/run-shape";
import { StepLine } from "@/components/time/stems";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { endOfPath, errorHref, noteOf, refOf } from "@/features/feed/describe";
import { titleOf, tookOf } from "@/features/runs/names";
import { bytes, clock, count, duration, percent } from "@/lib/format";
import { by } from "./by";
import { organizationHref, workerHref, workersHref } from "@/lib/places";
import { runHref, runsHref } from "@/lib/routes";
import { stateLabel } from "@/lib/states";
import { cn } from "@/lib/utils";
import { type Need } from "./needs";
import { capital, inWords } from "@/lib/in-words";

/** One grid for what needs somebody and what runs, so that their shapes stand on one axis. */
export const COLUMNS = "grid-cols-[14px_minmax(0,1fr)] md:grid-cols-[14px_minmax(0,1fr)_minmax(140px,28%)_76px] gap-x-3 px-(--gutter)";
export const MORE = "flex min-h-9 w-full items-center px-(--gutter) pl-[calc(var(--gutter)+26px)] text-xs text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-offset-[-2px]";

export function NeedRow({ need, large, axis, at, mayRun }: { need: Need; /** The first one says everything it knows. */ large: boolean; axis: number; /** When the queue was read. */ at: number; mayRun: string[] }) {
  if (need.kind === "failed" && need.run && large) return <Failure run={need.run} axis={axis} mayRun={mayRun.includes(need.repository.tenant)} />;
  const { mark, title, detail, href, action, figure, value } = lineOf(need, axis, at);
  return (
    <li className={cn("grid items-center border-b py-2.5 last:border-b-0", COLUMNS)}>
      <StateGlyph state={mark} label={mark === "warning" ? "Warning" : true} />
      <div className="min-w-0">
        <h2 className="truncate font-medium" title={typeof title === "string" ? title : undefined}>
          <Link href={href} className="-my-0.5 block truncate py-0.5 hover:underline">
            {title}
          </Link>
        </h2>
        <p className="line-clamp-2 text-xs break-words text-muted-foreground">
          {detail}{" "}
          {action ? (
            <Link href={action.href} className="whitespace-nowrap text-foreground underline decoration-line-strong hover:decoration-current">
              {action.say}
            </Link>
          ) : null}
        </p>
      </div>
      <div className="max-md:hidden">{figure}</div>
      <span className="text-right text-xs max-md:hidden">{value}</span>
    </li>
  );
}

interface Line {
  mark: string;
  title: ReactNode;
  detail: ReactNode;
  href: ReturnType<typeof runHref>;
  action?: { say: string; href: ReturnType<typeof runHref> };
  figure?: ReactNode;
  value?: ReactNode;
}

function lineOf(need: Need, axis: number, at: number): Line {
  switch (need.kind) {
    case "failed": {
      const { run, repository, branch, state } = need;
      const place = `${repository.tenant}/${repository.name}`;
      if (!run) {
        const href = runsHref({ repository: place });
        return { mark: state, title: `${place}${branch ? ` ${branch}` : ""}`, detail: `${stateLabel(state)}.`, href, action: { say: "See its runs", href } };
      }
      const error = errorHref(run);
      return {
        mark: run.state,
        title: titleOf(run),
        detail: (
          <>
            {placeWords(run)}. <span className={run.state === "infra_failed" ? "text-warn" : "text-fail"}>{noteOf(run, undefined) ?? stateLabel(run.state)}</span>.
          </>
        ),
        href: runHref(run.id),
        action: error ? { say: "Open the error", href: error } : undefined,
        figure: <Shape run={run} axis={axis} />,
        value: clock(tookOf(run)),
      };
    }
    case "stuck": {
      const { run, known, jobs, age_ms } = need;
      const [first] = jobs;
      return {
        mark: "queued",
        title: known ? titleOf(known) : first!.name,
        detail: `${known ? `${known.repository.name}, ` : ""}${jobs.length > 1 ? `${count(jobs.length, "job")}, first ${first!.name}` : first!.name}: ${first!.text}.`,
        href: runHref(run),
        action: { say: "See the workers", href: workersHref() },
        figure: <span aria-hidden="true" className="dotted-line block h-px w-full" />,
        value: (
          <>
            <Elapsed since={at - age_ms} />
            <span className="sr-only"> waiting</span>
          </>
        ),
      };
    }
    case "offline": {
      const { machines } = need;
      const [first] = machines;
      const one = machines.length === 1;
      return {
        mark: "warning",
        title: one ? `${first!.name} is offline` : `${capital(inWords(machines.length))} workers are offline`,
        detail: one ? first!.last_seen_ms ? <>Last seen <Ago ms={first!.last_seen_ms} />.</> : "Never seen." : `${machines.slice(0, 3).map(({ name }) => name).join(", ")}${machines.length > 3 ? ` and ${machines.length - 3} more` : ""}.`,
        href: one ? workerHref(first!.id) : workersHref(),
      };
    }
    case "outdated":
      return { mark: "warning", title: `${count(need.count, "worker runs", "workers run")} another version than the controller`, detail: "The page about workers has the command that updates them.", href: workersHref() };
    case "storage": {
      const { organization, care } = need;
      const href = organizationHref(organization, "storage");
      return {
        mark: "warning",
        title: care.storage === "hard" ? `The storage of ${organization} is full` : `The storage of ${organization} is filling up`,
        detail: `${bytes(care.used_bytes)}${care.quota_bytes ? ` of ${bytes(care.quota_bytes)}` : ""} used.`,
        href,
        value: care.quota_bytes ? <span className="text-warn">{percent(care.used_bytes / care.quota_bytes)}</span> : null,
      };
    }
    case "refused":
      return { mark: "warning", title: `GitHub refused ${count(need.count, "result")} of ${need.organization}`, detail: "In the last 24 hours. A pull request may still show an older state.", href: organizationHref(need.organization, "repositories") };
    case "slower": {
      const { repository, change_ms, usual_ms, days } = need.of;
      return {
        mark: "warning",
        title: `${repository.tenant}/${repository.name} got ${duration(change_ms)} slower`,
        detail: `Usually ${clock(usual_ms)}, a week ago ${clock(usual_ms! - change_ms!)}.`,
        href: runsHref({ repository: `${repository.tenant}/${repository.name}` }),
        figure: <StepLine days={days} slower />,
        value: <span className="text-warn">{by(change_ms!)}</span>,
      };
    }
  }
}

const placeWords = (run: RunSummary) => `${run.repository.name}${refOf(run) ? ` ${refOf(run)}` : ""}${run.author ? `, ${run.author}` : ""}`;

const Shape = ({ run, axis, className }: { run: RunSummary; axis: number; className?: string }) => (run.jobs?.length ? <RunShape lanes={lanesOf(run.jobs)} axis={axis} usual={run.usual_ms} className={className} /> : null);

function Failure({ run, axis, mayRun }: { run: RunSummary; axis: number; mayRun: boolean }) {
  const { failure, state } = run;
  const [busy, setBusy] = useState(false);
  const error = errorHref(run);
  const infra = state === "infra_failed";
  const message = !infra && failure?.message?.trim();
  const end = failure?.path ? endOfPath(failure.path, 60) : null;

  async function again() {
    setBusy(true);
    const answer = await post<Rerun>(`/api/v1/runs/${run.id}/rerun`, { jobs: "failed" });
    setBusy(false);
    if (answer.ok) toast("done", `${count(answer.value.jobs.length, "job")} of “${titleOf(run)}” ${answer.value.jobs.length === 1 ? "runs" : "run"} again.`);
    else toast("failed", `Nothing was run again. ${explain(answer.error)}`);
  }

  return (
    <li className={cn("grid items-start border-b py-3.5 last:border-b-0", COLUMNS, infra ? "bg-warn-tint" : "border-fail-line bg-fail-tint")}>
      <StateGlyph state={state} label className="mt-[5px]" />
      <div className="min-w-0">
        <h2 className="line-clamp-3 text-base text-pretty break-words">
          <Link href={runHref(run.id)} className="hover:underline">
            {message ? message.split("\n", 1)[0] : (noteOf(run, undefined) ?? stateLabel(state))}
          </Link>
        </h2>
        <p className="mt-0.5 text-xs break-words text-muted-foreground">
          <span className="text-foreground">{titleOf(run)}</span>, {placeWords(run)}, <Ago ms={run.finished_ms ?? run.created_ms} className="whitespace-nowrap" />
        </p>
        {failure && !infra && (failure.values.length || end) ? (
          <p className="mt-1.5 flex flex-wrap gap-x-4 gap-y-0.5 font-mono text-xs text-muted-foreground">
            {failure.values.slice(0, 2).map(({ label, value }, i) => (
              <span key={i} className="max-w-full truncate" title={value}>
                {label} <span className={cn("font-medium", i ? "text-foreground" : "text-fail")}>{value || "nothing"}</span>
              </span>
            ))}
            {end ? (
              <span className="min-w-0 [overflow-wrap:anywhere]" title={failure.path!}>
                {end}
                {failure.line === null ? "" : `:${failure.line}`}
              </span>
            ) : null}
          </p>
        ) : null}
        <div className="mt-3 flex flex-wrap gap-2">
          {error ? (
            <Link href={error} className={buttonVariants({ variant: "primary", size: "sm" })}>
              Open the error
            </Link>
          ) : (
            <Link href={runHref(run.id)} className={buttonVariants({ variant: "primary", size: "sm" })}>
              Open run
            </Link>
          )}
          {mayRun ? (
            <BusyButton size="sm" busy={busy} onClick={() => void again()}>
              Run failed jobs again
            </BusyButton>
          ) : null}
        </div>
      </div>
      <Shape run={run} axis={axis} className="mt-1.5 max-md:hidden" />
      <span className="mt-0.5 text-right text-xs max-md:hidden">{clock(tookOf(run))}</span>
    </li>
  );
}
