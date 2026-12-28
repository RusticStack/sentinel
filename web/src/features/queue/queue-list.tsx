"use client";
import { useMemo, useState } from "react";
import { type About, faultIn, newerWork, type Work, workPath } from "@/api/aggregate";
import { get } from "@/api/browser";
import type { Topic } from "@/api/live";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { useChanges } from "@/components/shell/changes";
import { StateGlyph } from "@/components/state";
import { OPENS, RowLink } from "@/components/table/opens";
import { useRowKeys } from "@/components/table/use-row-keys";
import { Elapsed } from "@/components/time/elapsed";
import { TriangleAlertIcon } from "@/components/ui/icons";
import { listed, refOf, titleOf } from "@/features/runs/names";
import { count } from "@/lib/format";
import { capital } from "@/lib/in-words";
import { now } from "@/lib/now";
import { runHref } from "@/lib/routes";
import { cn } from "@/lib/utils";
import { ReasonText } from "./reason-text";
import { pauseText } from "./reasons";
import { reasonsOf, sentenceOf, type Waiting, waitingOf } from "./waiting";

const TOPICS: readonly Topic[] = ["queue"];
/** Runs, because the queue knows their numbers only. */
const PARTS: (keyof Work)[] = ["queue", "pending", "active"];
const COLUMNS = "lg:grid-cols-[14px_minmax(0,2fr)_minmax(0,3fr)_4.5rem]";
const MOST_REASONS = 12;

export function QueueList({ initial, about, at: first }: { initial: Work; about: About; /** When the server read it. */ at: number }) {
  const [work, setWork] = useState(initial);
  const [at, setAt] = useState(first);
  const list = useRowKeys("run");
  const { since, ended } = useChanges(TOPICS, first, async () => {
    const answer = await get<Work>(workPath(PARTS, about));
    if (!answer.ok) return answer.error;
    setWork((was) => newerWork(was, answer.value));
    if (answer.value.queue?.every(({ ok }) => ok)) setAt(now());
    return faultIn(answer.value);
  });
  const waiting = useMemo(() => waitingOf(work), [work]);
  const { queue = [] } = work;
  const answers = queue.flatMap((answer) => (answer.ok ? [answer.value] : []));
  const total = answers.reduce((sum, answer) => sum + answer.total, 0);
  const inHand = answers.reduce((sum, { jobs }) => sum + jobs.length, 0);
  const paused = answers.find(({ placement_paused }) => placement_paused)?.placement_paused;
  const failed = queue.flatMap((answer) => (answer.ok ? [] : [answer]));
  const stuck = waiting.filter((each) => each.stuck);
  const others = waiting.filter((each) => !each.stuck);

  return (
    <div ref={list} data-stale={since || ended ? "" : undefined}>
      <PageHead
        title={failed.length && !total ? "The queue could not be read" : sentenceOf(total, waiting, failed.length > 0)}
        facts={
          ended ? (
            <span className="text-warn">
              Your session has ended. <a href="/login?next=/queue" className="underline">Sign in</a>
            </span>
          ) : since ? (
            <span className="text-warn">Not live since {new Date(since).toTimeString().slice(0, 5)}. Connecting again.</span>
          ) : inHand < total ? (
            `The ${inHand} oldest are listed.`
          ) : waiting.length || failed.length ? null : (
            "A job that waits more than a moment is listed here with its reason."
          )
        }
      />
      {paused ? (
        <p role="status" className="flex items-start gap-2.5 border-t bg-warn-tint px-(--gutter) py-3">
          <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warn" />
          <span>
            <span className="font-medium">No new work starts at the moment:</span> {pauseText(paused)}. What runs already goes on.
          </span>
        </p>
      ) : null}
      {failed[0] ? (
        <div className="-mb-px">
          <Problem fault={failed[0].error} what={`the queue of ${listed(failed.map(({ organization }) => organization))}`} />
        </div>
      ) : null}
      {waiting.length ? (
        <div className={cn("sticky top-(--sticky-top) z-10 grid h-7 items-center gap-x-4 border-y bg-well px-(--gutter) text-2xs text-faint max-lg:hidden", COLUMNS)} aria-hidden="true">
          <span className="col-start-2">Change</span>
          <span>What it waits for</span>
          <span className="text-right">Waited</span>
        </div>
      ) : null}
      <div className={waiting.length ? "max-lg:border-t" : ""}>
        <Group title="Need somebody" of={stuck} at={at} />
        <Group title={stuck.length ? "Start by themselves" : "Waiting"} of={others} at={at} />
      </div>
    </div>
  );
}

function Group({ title, of, at }: { title: string; of: Waiting[]; at: number }) {
  if (!of.length) return null;
  return (
    <section aria-label={title}>
      <h2 className="flex h-8 items-center gap-2 border-b px-(--gutter) text-xs text-muted-foreground">
        {title} <span className="text-faint">{of.length}</span>
      </h2>
      <ul>
        {of.map((waiting) => (
          <Row key={waiting.run} of={waiting} at={at} />
        ))}
      </ul>
    </section>
  );
}

function Row({ of: { run, known, jobs, age_ms, stuck }, at }: { of: Waiting; at: number }) {
  const title = known ? titleOf(known) : jobs[0]!.name;
  const reasons = reasonsOf(jobs);
  const shown = reasons.length > MOST_REASONS ? reasons.slice(0, MOST_REASONS - 1) : reasons;
  const rest = reasons.slice(shown.length).reduce((sum, { names }) => sum + names.length, 0);
  return (
    <li className={cn("border-b transition-colors hover:bg-muted", OPENS)}>
      <div className={cn("grid grid-cols-[14px_minmax(0,1fr)_auto] items-start gap-x-3 gap-y-1 px-(--gutter) py-2.5 lg:gap-x-4", COLUMNS)}>
        <StateGlyph state={stuck ? "warning" : "queued"} label={stuck ? "Will not start by itself" : "Waits"} className="mt-[3px]" />
        <div className="min-w-0">
          <RowLink href={runHref(run)} title={title} className="block truncate font-medium focus-visible:outline-offset-1">
            {title}
          </RowLink>
          {known ? (
            <p className="flex gap-1 text-xs text-muted-foreground" title={`${known.repository.tenant}/${known.repository.name} ${refOf(known)}`}>
              <span className="max-w-1/2 shrink-0 truncate">{known.repository.name}</span>
              <span className="min-w-0 truncate">· {refOf(known)}</span>
              {known.author ? <span className="max-w-1/3 shrink-0 truncate">· {known.author}</span> : null}
            </p>
          ) : null}
        </div>
        <Elapsed since={at - age_ms} className="text-right lg:order-last" />
        <ul className="flex min-w-0 flex-col gap-1 text-xs max-lg:col-span-2 max-lg:col-start-2">
          {shown.map(({ reason, names, stuck: is }) => (
            <li key={reason.text} className={cn("text-pretty wrap-anywhere", is ? "text-foreground" : "text-muted-foreground")}>
              <span className="font-medium text-foreground">{listed(names)}</span>
              {": "}
              <ReasonText of={reason} />
            </li>
          ))}
          {rest ? <li className="text-faint">{count(rest, "more job")} for other reasons</li> : null}
        </ul>
      </div>
    </li>
  );
}
