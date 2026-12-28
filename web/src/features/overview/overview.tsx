"use client";
import { lazy, Suspense, useMemo, useState } from "react";
import { type About, faultIn, newerWork, type Work, workPath } from "@/api/aggregate";
import { get } from "@/api/browser";
import { WithRail } from "@/components/page/layouts";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Section } from "@/components/page/section";
import { useChanges } from "@/components/shell/changes";
import { axisFor } from "@/components/time/axis";
import { DayBars, dayWords } from "@/components/time/day-bars";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { now } from "@/lib/now";
import { runsHref } from "@/lib/routes";
import { tookOf } from "@/features/runs/names";
import { MORE, NeedRow } from "./need-row";
import { CAUSES, firstOf, needsOf, PARTS, sentenceOf } from "./needs";
import { RunningRow } from "./running-row";
import { Crew } from "./crew";

/** Below everything that needs somebody: it stands in the page as sent, and its script comes after the rest. */
const Repositories = lazy(() => import("./repositories").then(({ Repositories }) => ({ default: Repositories })));

const ALL = new Intl.ListFormat("en-GB");
const MOST_NEEDS = 5;
const MOST_RUNNING = 6;
/** It is looked at from across the room, and its reads are of everything. */
const EVERY_MS = 5_000;

export function Overview({ initial, about, at: first, mayRun }: { initial: Work; about: About; /** When the server read it. */ at: number; /** The organizations whose jobs the reader may run again. */ mayRun: string[] }) {
  const [work, setWork] = useState(initial);
  const [at, setAt] = useState(first);
  // The queue says how long a job has waited, and not since when.
  const [queueAt, setQueueAt] = useState(first);
  const [all, setAll] = useState(false);
  const { since, ended } = useChanges(
    CAUSES,
    first,
    async (of) => {
      const answer = await get<Work>(workPath(of.flatMap((cause) => PARTS[cause]).filter((part) => part in initial), about));
      if (!answer.ok) return answer.error;
      setWork((was) => newerWork(was, answer.value));
      setAt(now());
      if (answer.value.queue?.every(({ ok }) => ok)) setQueueAt(now());
      return faultIn(answer.value);
    },
    EVERY_MS,
  );

  const needs = useMemo(() => needsOf(work), [work]);
  const { active, day, repositories, workers = [] } = work;
  const running = active?.ok ? active.value.runs : [];
  const shown = running.slice(0, MOST_RUNNING);
  const list = all ? needs : firstOf(needs, MOST_NEEDS);
  const [big] = list;
  const { axis } = useMemo(() => {
    const drawn = [...(big?.kind === "failed" && big.run ? [big.run] : []), ...shown];
    return axisFor(drawn.map((run) => Math.max(tookOf(run) ?? at - run.queued_ms, run.usual_ms ?? 0)), { cover: 0.85 });
  }, [big, shown.map(({ id }) => id).join(), at]);
  // Without these, that nothing is said here means nothing.
  const missing = [
    { what: "the runs that failed", part: [...(work.failed ?? []), work.mine].find((part) => part && !part.ok) },
    { what: "the runs in progress", part: active },
    { what: "the state of your repositories", part: repositories },
    { what: "the queue", part: work.queue?.find(({ ok }) => !ok) },
  ].flatMap(({ what, part }) => (part && !part.ok ? [{ what, fault: part.error }] : []));
  const total = repositories?.ok ? repositories.value.total : null;

  return (
    <div data-stale={since || ended ? "" : undefined} className={repositories?.ok && total! > 1 ? "-mt-px" : "-mt-px border-b"}>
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
        {list.length ? (
          <ul aria-label="Needs you" className={missing.length ? "" : "border-t"}>
            {list.map((need, i) => (
              <NeedRow key={need.key} need={need} large={i === 0} axis={axis} at={queueAt} mayRun={mayRun} />
            ))}
            {needs.length > MOST_NEEDS ? (
              <li>
                <button type="button" aria-expanded={all} onClick={() => setAll(!all)} className={MORE}>
                  {all ? "Show fewer" : `${needs.length - list.length} more`}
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
            <ul>
              {shown.map((run) => (
                <RunningRow key={run.id} run={run} axis={axis} first={first} />
              ))}
            </ul>
          </Section>
        ) : null}
        {!list.length && !shown.length && !missing.length ? (
          <div className="border-t px-(--gutter) py-6 text-muted-foreground">
            <p>No default branch is failing, and nothing of yours is. Nothing runs at the moment.</p>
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
