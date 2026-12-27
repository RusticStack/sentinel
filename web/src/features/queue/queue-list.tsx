"use client";
import { useSearchParams } from "next/navigation";
import { type CSSProperties, useMemo, useState } from "react";
import { type About, faultIn, newerWork, type Work, workPath } from "@/api/aggregate";
import { get } from "@/api/browser";
import type { Topic } from "@/api/live";
import type { Loaded } from "@/api/loaded";
import type { Pipeline } from "@/api/types";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { useChanges } from "@/components/shell/changes";
import { StateGlyph } from "@/components/state";
import { Elapsed } from "@/components/time/elapsed";
import { TriangleAlertIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { originWidth } from "@/features/feed/columns";
import { Origin } from "@/features/feed/origin";
import { useRows } from "@/features/feed/use-rows";
import { capital } from "@/features/overview/needs";
import { listed, titleOf } from "@/features/runs/names";
import { now } from "@/lib/now";
import { queueHref } from "@/lib/places";
import { runHref } from "@/lib/routes";
import { cn } from "@/lib/utils";
import { WaitPanel } from "./panel";
import { pauseText } from "./reasons";
import { sentenceOf, type Waiting, waitingOf } from "./waiting";

const TOPICS: readonly Topic[] = ["queue", "workers"];
/** Runs, because the queue knows their numbers only. */
const PARTS: Record<string, (keyof Work)[]> = { queue: ["queue", "pending", "active"], workers: ["workers"] };
const COLUMNS = "lg:grid-cols-[14px_min(var(--origin,8.5rem),10rem)_minmax(0,1fr)_4rem_4.5rem] 2xl:grid-cols-[14px_var(--origin,8.5rem)_minmax(0,1fr)_4rem_4.5rem]";

export function QueueList({ initial, about, at: first, pipeline }: { initial: Work; about: About; /** When the server read it. */ at: number; /** Of the run that is selected first. */ pipeline: { run: string; of: Loaded<Pipeline> } | null }) {
  const [work, setWork] = useState(initial);
  const [at, setAt] = useState(first);
  const params = useSearchParams();
  // The first stays the one shown while others come and go above it.
  const [chosen, setChosen] = useState(() => params.get("run") ?? waitingOf(initial)[0]?.run ?? null);
  const { since, ended } = useChanges(TOPICS, first, async (of) => {
    const answer = await get<Work>(workPath(of.flatMap((topic) => PARTS[topic]!), about));
    if (!answer.ok) return answer.error;
    setWork((was) => newerWork(was, answer.value));
    if (answer.value.queue?.every(({ ok }) => ok)) setAt(now());
    return faultIn(answer.value);
  });
  const waiting = useMemo(() => waitingOf(work), [work]);
  const { queue = [], workers = [] } = work;
  const answers = queue.flatMap((answer) => (answer.ok ? [answer.value] : []));
  const total = answers.reduce((sum, answer) => sum + answer.total, 0);
  const inHand = answers.reduce((sum, { jobs }) => sum + jobs.length, 0);
  const paused = answers.find(({ placement_paused }) => placement_paused)?.placement_paused;
  const failed = queue.flatMap((answer) => (answer.ok ? [] : [answer]));
  const selected = waiting.find(({ run }) => run === chosen) ?? waiting[0];
  const origin = useMemo(() => originWidth(waiting.flatMap(({ known }) => (known ? [known] : [])), false), [waiting]);
  const { list, press } = useRows({ selected: selected?.run, choose: setChosen, hrefOf: runHref, addressOf: (run) => queueHref({ run }) });
  const stuck = waiting.filter((each) => each.stuck);
  const others = waiting.filter((each) => !each.stuck);

  return (
    <div className={cn("grid flex-1 grid-cols-[minmax(0,1fr)]", selected && "xl:grid-cols-[minmax(0,1fr)_23rem]")} style={{ "--origin": `${origin}px` } as CSSProperties} data-stale={since || ended ? "" : undefined}>
      <div className={cn("min-w-0", selected && "xl:border-r")}>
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
            <span className="col-start-2">Repository</span>
            <span>Change and reason</span>
            <span className="text-right">Jobs</span>
            <span className="text-right">Waited</span>
          </div>
        ) : null}
        <div ref={list} onClick={press} className={waiting.length ? "max-lg:border-t" : ""}>
          <Group title="Need somebody" of={stuck} at={at} selected={selected} />
          <Group title={stuck.length ? "Start by themselves" : "Waiting"} of={others} at={at} selected={selected} />
        </div>
      </div>
      {selected ? <WaitPanel key={selected.run} of={selected} at={at} workers={workers} pipeline={pipeline?.run === selected.run ? pipeline.of : null} /> : null}
    </div>
  );
}

function Group({ title, of, at, selected }: { title: string; of: Waiting[]; at: number; selected: Waiting | undefined }) {
  if (!of.length) return null;
  return (
    <section aria-label={title}>
      <h2 className="flex h-8 items-center gap-2 border-b px-(--gutter) text-xs text-muted-foreground">
        {title} <span className="text-faint">{of.length}</span>
      </h2>
      <ul>
        {of.map((waiting) => (
          <Row key={waiting.run} of={waiting} at={at} selected={waiting === selected} />
        ))}
      </ul>
    </section>
  );
}

function Row({ of: { run, known, jobs, age_ms, stuck }, at, selected }: { of: Waiting; at: number; selected: boolean }) {
  const [first] = jobs;
  const title = known ? titleOf(known) : first!.name;
  const why = known ? `${first!.name}: ${first!.reason.text}` : capital(first!.reason.text);
  return (
    <li
      data-run={run}
      data-selected={selected || undefined}
      className="relative border-b hover:bg-muted has-[a:focus-visible]:bg-muted xl:data-selected:bg-accent xl:data-selected:before:absolute xl:data-selected:before:inset-y-0 xl:data-selected:before:left-0 xl:data-selected:before:w-0.5 xl:data-selected:before:bg-foreground"
    >
      <div className={cn("grid grid-cols-[14px_minmax(0,1fr)_auto] items-center gap-x-3 gap-y-0.5 px-(--gutter) py-2 lg:gap-x-4", COLUMNS)}>
        <StateGlyph state={stuck ? "warning" : "queued"} label={stuck ? "Will not start by itself" : "Waits"} />
        {known ? <Origin run={known} author className="max-lg:order-5 max-lg:col-start-2" /> : <span className="max-lg:hidden" />}
        <span className="min-w-0">
          <Link href={runHref(run)} title={title} className="block truncate font-medium hover:underline focus-visible:outline-offset-1">
            {title}
          </Link>
          <span className="line-clamp-2 text-xs text-muted-foreground lg:block lg:truncate" title={why}>
            {why}
          </span>
        </span>
        <span className="text-right text-xs text-muted-foreground max-lg:order-6 max-lg:col-start-3">
          {jobs.length}
          <span className="lg:sr-only"> {jobs.length === 1 ? "job" : "jobs"}</span>
        </span>
        <Elapsed since={at - age_ms} className="text-right" />
      </div>
    </li>
  );
}
