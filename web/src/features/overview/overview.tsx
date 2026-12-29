"use client";
import { lazy, Suspense, useMemo, useState } from "react";
import { type About, faultIn, newerWork, type Work, workPath } from "@/api/aggregate";
import { get } from "@/api/browser";
import { WithRail } from "@/components/page/layouts";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Section } from "@/components/page/section";
import { useChanges } from "@/components/shell/changes";
import { DayBars, dayWords } from "@/components/time/day-bars";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { now } from "@/lib/now";
import { runsHref } from "@/lib/routes";
import { useRowKeys } from "@/components/table/use-row-keys";
import { useStill } from "@/components/table/use-still";
import { RunRow } from "@/features/feed/row";
import { NeedRow } from "./need-row";
import { CAUSES, firstOf, needsOf, PARTS, sentenceOf } from "./needs";
import { Crew } from "./crew";

/** Below everything that needs somebody: it stands in the page as sent, and its script comes after the rest. */
const Repositories = lazy(() => import("./repositories").then(({ Repositories }) => ({ default: Repositories })));

const ALL = new Intl.ListFormat("en-GB");
const MOST_NEEDS = 5;
const MOST_RUNNING = 6;
/** It is looked at from across the room, and its reads are of everything. */
const EVERY_MS = 5_000;

export function Overview({ initial, about, at: first, mayRun }: { initial: Work; about: About; /** When the server read it. */ at: number; /** The organizations whose jobs the reader may run again. */ mayRun: string[] }) {
  // The queue says how long a job has waited, and not since when.
  const [newest, setNewest] = useState({ work: initial, queueAt: first });
  const list = useRowKeys("row");
  const { work, queueAt } = useStill(list, newest);
  const [all, setAll] = useState(false);
  const { since, ended } = useChanges(
    CAUSES,
    first,
    async (of) => {
      const answer = await get<Work>(workPath(of.flatMap((cause) => PARTS[cause]).filter((part) => part in initial), about));
      if (!answer.ok) return answer.error;
      const read = answer.value.queue?.every(({ ok }) => ok) ? now() : null;
      setNewest((was) => ({ work: newerWork(was.work, answer.value), queueAt: read ?? was.queueAt }));
      return faultIn(answer.value);
    },
    EVERY_MS,
  );

  const needs = useMemo(() => needsOf(work), [work]);
  const { active, day, repositories, workers = [] } = work;
  const running = active?.ok ? active.value.runs : [];
  const shown = running.slice(0, MOST_RUNNING);
  const looked = all ? needs : firstOf(needs, MOST_NEEDS);
  // Without these, that nothing is said here means nothing.
  const missing = [
    { what: "the runs that failed", part: [...(work.failed ?? []), work.mine].find((part) => part && !part.ok) },
    { what: "the runs in progress", part: active },
    { what: "the state of your repositories", part: repositories },
    { what: "the queue", part: work.queue?.find(({ ok }) => !ok) },
  ].flatMap(({ what, part }) => (part && !part.ok ? [{ what, fault: part.error }] : []));
  const total = repositories?.ok ? repositories.value.total : null;

  return (
    <div ref={list} data-stale={since || ended ? "" : undefined} className={repositories?.ok && total! > 1 ? "-mt-px" : "-mt-px border-b"}>
      <WithRail
        layout="dashboard"
        rail={
          <>
            <Section title="Last 24 hours" aside={day?.ok ? dayWords(day.value) : null}>
              {day?.ok ? (
                <div className="px-(--gutter) pb-4">
                  <DayBars of={day.value} />
                </div>
              ) : day ? (
                <Problem fault={day.error} what="the runs of the last day" />
              ) : null}
            </Section>
            <Crew workers={workers} work={work} />
          </>
        }
      >
        <PageHead title={sentenceOf(needs, active?.ok ? { count: running.length, more: active.value.next !== null } : null, missing.length > 0)} facts={ended ? <Gone /> : since ? <span className="text-warn">Not live since {new Date(since).toTimeString().slice(0, 5)}. Connecting again.</span> : null} />
        {missing[0] ? <Problem fault={missing[0].fault} what={ALL.format(missing.map(({ what }) => what))} /> : null}
        {looked.length ? (
          <ul aria-label="Needs you" className={missing.length ? "" : "border-t"}>
            {looked.map((need, i) => (
              <NeedRow key={need.key} need={need} first={i === 0} at={queueAt} mayRun={mayRun} />
            ))}
            {needs.length > MOST_NEEDS ? (
              <li>
                <button type="button" aria-expanded={all} onClick={() => setAll(!all)} className="flex min-h-9 w-full items-center border-b px-(--gutter) pl-[calc(var(--gutter)+28px)] text-xs text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-offset-[-2px]">
                  {all ? "Show fewer" : `${needs.length - looked.length} more`}
                </button>
              </li>
            ) : null}
          </ul>
        ) : null}
        {shown.length ? (
          <Section
            title="Running now"
            aside={
              <Link href={runsHref({ state: "active" })} className="hover:text-foreground hover:underline">
                {running.length > shown.length ? `All ${running.length}${active?.ok && active.value.next ? "+" : ""} runs` : "All runs"}
              </Link>
            }
          >
            <ul className="border-t">
              {shown.map((run) => (
                <RunRow key={run.id} run={run} first={first} mixed />
              ))}
            </ul>
          </Section>
        ) : null}
        {!looked.length && !shown.length && !missing.length ? (
          <div className="border-t px-(--gutter) py-6 text-muted-foreground">
            <p>
              {total !== null && repositories?.ok && total > repositories.value.repositories.length ? `Of the ${repositories.value.repositories.length} repositories used last, no default branch is failing` : "No default branch is failing"}, and nothing of yours is. Nothing runs at the moment.
            </p>
            <Link href={runsHref()} className={buttonVariants({ size: "sm", className: "mt-3" })}>
              See the last runs
            </Link>
          </div>
        ) : null}
      </WithRail>
      {/* About one repository the page above has said it all. */}
      {repositories?.ok && total! > 1 ? (
        <Suspense>
          <Repositories of={repositories.value} />
        </Suspense>
      ) : null}
    </div>
  );
}

const Gone = () => (
  <span className="text-warn">
    Your session has ended.{" "}
    <a href="/login" className="underline">
      Sign in
    </a>
  </span>
);
