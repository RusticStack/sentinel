"use client";
import { useMemo, useState } from "react";
import { type About, faultIn, newerWork, type Work, workPath } from "@/api/aggregate";
import { get } from "@/api/browser";
import type { Topic } from "@/api/live";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { useChanges } from "@/components/shell/changes";
import { StateGlyph } from "@/components/state";
import { ListRow } from "@/components/table/list-row";
import { useRowKeys } from "@/components/table/use-row-keys";
import { useStill } from "@/components/table/use-still";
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
import { Remedy } from "./remedy";
import { reasonsOf } from "./same-reason";
import { sentenceOf, type Waiting, waitingOf } from "./waiting";

const TOPICS: readonly Topic[] = ["queue"];
/** Runs, because the queue knows their numbers only. */
const PARTS: (keyof Work)[] = ["queue", "pending", "active"];
const MOST_REASONS = 12;

export function QueueList({ initial, about, at: first }: { initial: Work; about: About; /** When the server read it. */ at: number }) {
  const [newest, setNewest] = useState({ work: initial, at: first });
  const list = useRowKeys("run");
  const { work, at } = useStill(list, newest);
  const { since, ended } = useChanges(TOPICS, first, async () => {
    const answer = await get<Work>(workPath(PARTS, about));
    if (!answer.ok) return answer.error;
    const read = answer.value.queue?.every(({ ok }) => ok) ? now() : null;
    setNewest((was) => ({ work: newerWork(was.work, answer.value), at: read ?? was.at }));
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
      <div className={waiting.length ? "border-t" : ""}>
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
    <ListRow
      href={runHref(run)}
      mark={<StateGlyph state={stuck ? "warning" : "queued"} label={stuck ? "Will not start by itself" : "Waits"} />}
      title={title}
      tip={title}
      line={known ? [known.repository.name, `#${known.number}`, known.pr === null ? refOf(known) : `PR #${known.pr}`, known.author].filter(Boolean).join(" · ") : null}
      end={<Elapsed since={at - age_ms} />}
    >
      <ul className="mt-1.5 flex max-w-3xl flex-col gap-1 text-xs">
        {shown.map(({ reason, names, stuck: is, fault, key }) => (
          <li key={key} className={cn("text-pretty wrap-anywhere", is ? "text-foreground" : "text-muted-foreground")}>
            <span className="font-medium text-foreground">{listed(names)}</span>
            {": "}
            <ReasonText of={reason} />
            {fault ? `. ${reason.code === "runs_again" ? "" : "A fault ended its last attempt: "}${fault}` : null}
            {is ? <Remedy of={reason} className={cn("text-muted-foreground", fault ? "before:content-['_']" : "before:content-['._']")} /> : null}
          </li>
        ))}
        {rest ? <li className="text-faint">{count(rest, "more job")} for other reasons</li> : null}
      </ul>
    </ListRow>
  );
}
