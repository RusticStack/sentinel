"use client";
import type { Route } from "next";
import { useCallback, useDeferredValue, useMemo, useRef, useState, useTransition } from "react";
import { get } from "@/api/browser";
import type { RunSummary } from "@/api/types";
import type { Topic } from "@/api/live";
import { useChanges } from "@/components/shell/changes";
import { Button, buttonVariants } from "@/components/ui/button";
import { ArrowUpIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { count } from "@/lib/format";
import { type RunsFilter, runsHref } from "@/lib/routes";
import { toast } from "@/components/form/messages";
import { useRowKeys } from "@/components/table/use-row-keys";
import { useStill } from "@/components/table/use-still";
import { RunFilters } from "./filters";
import { byNumber, isMatch } from "./query";
import { type Feed, readRuns } from "./read";
import { RunRow } from "./row";

/** More stay out of the document: the list then goes on at an address of its own. */
const MOST = 300;
const TOPICS: readonly Topic[] = ["runs", "queue"];
/** For as long as a pointer over the list has rested less than this, new runs are announced above and not put in. */
const REST_MS = 15_000;
/** Near enough to the top to see a row come in. */
const TOP_PX = 120;

const same = (a: RunSummary, b: RunSummary) => JSON.stringify(a) === JSON.stringify(b);

/** Puts an answer about the first page into the rows in hand. Rows that did not change stay the same objects. */
function mergeInto(rows: RunSummary[], { runs, next }: Feed): RunSummary[] {
  const known = new Map(rows.map((row) => [row.id, row]));
  const last = runs.at(-1);
  const first = runs.map((run) => {
    const old = known.get(run.id);
    return old && same(old, run) ? old : run;
  });
  // Within the reach of the answer, what it does not name is no longer part of the list.
  const named = new Set(runs.map(({ id }) => id));
  const rest = next && last ? rows.filter(({ id, created_ms }) => !named.has(id) && (created_ms < last.created_ms || (created_ms === last.created_ms && id < last.id))) : [];
  return [...first, ...rest];
}

/** `page`: where the list stands, which is not said again in its rows. */
export function RunList({ initial, at: serverAt, filter, page, narrow }: { initial: Feed; /** When the server read it. */ at: number; filter: RunsFilter; page: Route; narrow: string | null }) {
  const list = useRowKeys("run");
  const [feed, setFeed] = useState(initial);
  /** An answer with runs that are not in the list yet, while the reader is further down. */
  const [waiting, setWaiting] = useState<Feed | null>(null);
  const [fresh, setFresh] = useState<ReadonlySet<string>>(new Set());
  const [typed, setTyped] = useState("");
  const [older, startOlder] = useTransition();
  const feedNow = useRef(feed);
  feedNow.current = feed;

  const words = useDeferredValue(typed.trim());
  const still = useStill(list, feed.runs, REST_MS);
  /** The rows that stand, each with the newest that is known of it. */
  const standing = useMemo(() => {
    if (still === feed.runs) return still;
    const known = new Map(feed.runs.map((run) => [run.id, run]));
    return still.map((run) => known.get(run.id) ?? run);
  }, [still, feed.runs]);
  const rows = useMemo(() => (words && words !== filter.q ? standing.filter((run) => isMatch(run, words)) : standing), [standing, words, filter.q]);

  const take = useCallback((next: Feed) => {
    const known = new Set(feedNow.current.runs.map(({ id }) => id));
    setFresh(new Set(next.runs.filter(({ id }) => !known.has(id)).map(({ id }) => id)));
    setFeed((was) => ({ ...next, runs: mergeInto(was.runs, next), next: was.runs.length > next.runs.length ? was.next : next.next, waits: { ...was.waits, ...next.waits } }));
    setWaiting(null);
  }, []);

  const { since, ended } = useChanges(TOPICS, serverAt, async (of) => {
    const { runs } = feedNow.current;
    // The queue only says why a run in this list does not start.
    if (!of.includes("runs") && !runs.some(({ state }) => state === "pending")) return null;
    const answer = await readRuns(get, filter, narrow);
    if (!answer.ok) return answer.error;
    const known = new Set(feedNow.current.runs.map(({ id }) => id));
    const news = answer.value.runs.some(({ id }) => !known.has(id));
    if (!news || scrollY < TOP_PX) take(answer.value);
    else {
      // What is on the screen goes on; the new ones wait above.
      setWaiting(answer.value);
      setFeed((was) => ({ ...was, runs: mergeInto(was.runs, { ...answer.value, runs: answer.value.runs.filter(({ id }) => known.has(id)) }), waits: { ...was.waits, ...answer.value.waits } }));
    }
    return null;
  });

  const groups = byNumber(rows, words || filter.q);
  const listOf = (runs: RunSummary[], label: string) => (
    <ul aria-label={label}>
      {runs.map((run) => (
        <RunRow key={run.id} run={run} wait={feed.waits[run.id]} first={serverAt} mixed={!filter.repository} calm={filter.state === "failed"} fresh={fresh.has(run.id)} />
      ))}
    </ul>
  );

  const more = feed.next && runsHref({ ...filter, after: feed.next }, page);
  const showOlder = () =>
    startOlder(async () => {
      const answer = await readRuns(get, { ...filter, after: feed.next! }, narrow);
      if (!answer.ok) return toast("failed", `Could not read older runs. ${answer.error.message}`);
      const known = new Set(feedNow.current.runs.map(({ id }) => id));
      const added = answer.value.runs.filter(({ id }) => !known.has(id));
      setFeed((was) => ({ runs: [...was.runs, ...added], next: answer.value.next, among: was.among === null ? null : was.among + (answer.value.among ?? 0), waits: { ...was.waits, ...answer.value.waits } }));
    });
  const top = standing[0]?.created_ms ?? 0;
  const news = (waiting ?? feed).runs.filter(({ id, created_ms }) => created_ms >= top && !standing.some((each) => each.id === id)).length;

  return (
    <div className="flex min-w-0 flex-1 flex-col" data-stale={since || ended ? "" : undefined}>
      <RunFilters filter={filter} at={page} narrow={narrow} onType={setTyped} />
      <Says filter={filter} among={feed.among} found={rows.length} typed={words && words !== filter.q ? words : ""} of={feed.runs.length} since={since} ended={ended} />
        <div ref={list}>
          {news ? (
            <div className="sticky top-[calc(var(--sticky-top)+2.5rem)] z-10 h-0 text-center">
              <Button
                size="sm"
                variant="primary"
                className="arrive -translate-y-1/2 shadow-overlay"
                onClick={() => {
                  if (waiting) take(waiting);
                  scrollTo({ top: 0 });
                }}
              >
                <ArrowUpIcon className="size-3.5" />
                {count(news, "new run")}
              </Button>
            </div>
          ) : null}
          <div className="@container border-t">
            {groups
              ? groups.map(({ title, runs }) => (
                  <section key={title}>
                    <h2 className="flex h-8 items-center border-b px-(--gutter) text-xs text-muted-foreground">{title}</h2>
                    {listOf(runs, title)}
                  </section>
                ))
              : listOf(rows, "Runs")}
          </div>
        </div>
        {rows.length ? null : <p className="px-(--gutter) py-10 text-muted-foreground">None of these runs matches “{words}”.</p>}
        <div className="flex flex-wrap items-center gap-3 px-(--gutter) py-4 text-xs text-faint">
          {filter.after ? (
            <Link href={runsHref({ ...filter, after: undefined }, page)} className={buttonVariants({ size: "sm" })}>
              Newest runs
            </Link>
          ) : null}
          {more ? (
            <Link
              href={more}
              aria-disabled={older}
              className={buttonVariants({ size: "sm" })}
              onClick={(event) => {
                if (event.ctrlKey || event.metaKey || event.shiftKey || feed.runs.length >= MOST) return;
                event.preventDefault();
                if (!older) showOlder();
              }}
            >
              {older ? "Reading…" : "Show older runs"}
            </Link>
          ) : filter.q ? null : (
            "These are the oldest runs."
          )}
        </div>
    </div>
  );
}

/** What the list is, where that is not what the toolbar says, and that it is no longer live. */
function Says({ filter: { q }, among, found, typed, of, since, ended }: { filter: RunsFilter; among: number | null; found: number; typed: string; of: number; since: number | null; ended: boolean }) {
  const search = typed ? (
    <>
      {count(found, "run")} of the {of} listed. Press Enter to search all runs.
    </>
  ) : q && among !== null ? (
    <>
      “{q}” is no branch, so these are the runs with it in their title, author or repository, among the {among} newest.
    </>
  ) : null;
  if (!search && !since && !ended) return null;
  return (
    <div role="status" className="flex flex-wrap gap-x-4 gap-y-1 px-(--gutter) pb-3 text-xs text-muted-foreground">
      {ended ? (
        <span className="text-warn">
          Your session has ended.{" "}
          <a href={`/login?next=${encodeURIComponent(typeof location === "undefined" ? "/runs" : location.pathname + location.search)}`} className="underline">
            Sign in
          </a>
        </span>
      ) : since ? (
        <span className="text-warn">Not live since {new Date(since).toTimeString().slice(0, 5)}. Connecting again.</span>
      ) : null}
      {search ? <span>{search}</span> : null}
    </div>
  );
}
