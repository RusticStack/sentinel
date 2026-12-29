"use client";
import { useMemo, useState } from "react";
import { type About, faultIn, newerWork, type Work, workPath } from "@/api/aggregate";
import { get } from "@/api/browser";
import { Board } from "@/components/page/layouts";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Section } from "@/components/page/section";
import { useChanges } from "@/components/shell/changes";
import { DayBars, dayWords } from "@/components/time/day-bars";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { now } from "@/lib/now";
import { ALL_REPOSITORIES, runsHref } from "@/lib/routes";
import { cn } from "@/lib/utils";
import { useRowKeys } from "@/components/table/use-row-keys";
import { useStill } from "@/components/table/use-still";
import { restsOnApproval } from "@/features/feed/describe";
import { RunRow } from "@/features/feed/row";
import { NeedRow } from "./need-row";
import { CAUSES, firstOf, needsOf, PARTS, sentenceOf, unseenOf } from "./needs";
import { Repositories } from "./repositories";
import { Crew } from "./crew";

const ALL = new Intl.ListFormat("en-GB");
const MOST_NEEDS = 5;
const MOST_RUNNING = 6;
const MOST_MINE = 8;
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
  const unseen = unseenOf(work);
  const { active, day, repositories, workers = [] } = work;
  // One that rests until the reader answers is above already, and nothing of it runs.
  const asking = new Set(needs.flatMap((need) => (need.kind === "approval" ? [need.of.run.id] : [])));
  const running = active?.ok ? active.value.runs.filter((run) => !(asking.has(run.id) && restsOnApproval(run))) : [];
  const shown = running.slice(0, MOST_RUNNING);
  const looked = all ? needs : firstOf(needs, MOST_NEEDS);
  // Without these, that nothing is said here means nothing.
  const missing = [
    { what: "the runs that failed", part: [...(work.failed ?? []), work.mine].find((part) => part && !part.ok) },
    { what: "what waits for your approval", part: work.approvals },
    { what: "the runs in progress", part: active },
    { what: "the state of your repositories", part: repositories },
    { what: "the queue", part: work.queue?.find(({ ok }) => !ok) },
  ].flatMap(({ what, part }) => (part && !part.ok ? [{ what, fault: part.error }] : []));
  const { total = 0, standing = null } = repositories?.ok ? repositories.value : {};
  const known = standing?.unnamed ? "that is known " : "";
  const said = new Set([...looked.map(({ key }) => key), ...shown.map(({ id }) => id), ...asking]);
  const mine = work.mine?.ok ? work.mine.value.runs.filter(({ id }) => !said.has(id)).slice(0, MOST_MINE) : [];

  return (
    <div ref={list} data-stale={since || ended ? "" : undefined} className="-mt-px border-b 3xl:border-b-0">
      <Board
        head={<PageHead title={sentenceOf(needs, active?.ok ? { count: running.length, more: active.value.next !== null } : null, missing.length > 0, unseen)} facts={ended ? <Gone /> : since ? <span className="text-warn">Not live since {new Date(since).toTimeString().slice(0, 5)}. Connecting again.</span> : null} />}
        // About one repository the page has said it all.
        below={repositories?.ok && total > 1 ? <Repositories of={repositories.value} /> : null}
        rail={
          <>
            <Section title="Last 24 hours">
              {day?.ok ? (
                <div className="px-(--gutter) pb-4">
                  <p className="mb-2 text-xs text-pretty text-muted-foreground">{dayWords(day.value)}</p>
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
        {missing[0] ? <Problem fault={missing[0].fault} what={ALL.format(missing.map(({ what }) => what))} /> : null}
        {looked.length ? (
          <ul aria-label="Needs you">
            {looked.map((need, i) => (
              <NeedRow key={need.key} need={need} first={i === 0} at={queueAt} mayRun={mayRun} />
            ))}
            {needs.length > MOST_NEEDS ? (
              <li>
                <button type="button" aria-expanded={all} onClick={() => setAll(!all)} className="flex min-h-9 w-full items-center border-b px-(--gutter) pl-[calc(var(--gutter)+28px)] text-xs text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-offset-[-2px]">
                  {all ? "Show fewer" : `${needs.length - looked.length + unseen} more`}
                </button>
              </li>
            ) : null}
            {unseen && all ? (
              <li className="border-b px-(--gutter) py-2 pl-[calc(var(--gutter)+28px)] text-xs text-muted-foreground">
                <Link href={ALL_REPOSITORIES} className="hover:text-foreground hover:underline">
                  All {standing!.failing.toLocaleString("en")} failing repositories
                </Link>
              </li>
            ) : null}
          </ul>
        ) : null}
        {shown.length ? (
          <Section
            title="Running now"
            // The row above has a line of its own.
            className={looked.length ? "-mt-px" : undefined}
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
          <div className="px-(--gutter) py-6 text-muted-foreground">
            <p>
              {standing?.unread ? `Of the ${(total - standing.unread).toLocaleString("en")} repositories used last, no default branch ${known}is failing` : `No default branch ${known}is failing`}, and nothing of yours is. Nothing runs at the moment.
            </p>
            <Link href={runsHref()} className={buttonVariants({ size: "sm", className: "mt-3" })}>
              See the last runs
            </Link>
          </div>
        ) : null}
        {/* Where the repositories stand beside this and not under it, there is room. */}
        {mine.length ? (
          <Section title="Your last runs" className={cn("max-3xl:hidden", (looked.length || shown.length) && "-mt-px")}>
            <ul className="border-t">
              {mine.map((run) => (
                <RunRow key={run.id} run={run} first={first} mixed />
              ))}
            </ul>
          </Section>
        ) : null}
      </Board>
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
