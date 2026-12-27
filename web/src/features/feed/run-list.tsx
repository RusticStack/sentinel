"use client";
import { useRouter, useSearchParams } from "next/navigation";
import { type MouseEvent, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState, useTransition } from "react";
import { get } from "@/api/browser";
import type { RunSummary } from "@/api/types";
import { going } from "@/components/shell/going";
import { useShortcut } from "@/components/shell/keys";
import { axisFor, Ruler } from "@/components/time";
import { Button, buttonVariants } from "@/components/ui/button";
import { ArrowUpIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { count } from "@/lib/format";
import { now } from "@/lib/now";
import { runHref, type RunsFilter, runsHref } from "@/lib/routes";
import { cn } from "@/lib/utils";
import { useZone } from "@/lib/zone";
import { toast } from "@/components/form/messages";
import { byDay, errorHref, isUnderWay } from "./describe";
import { tookOf } from "@/features/runs/names";
import { RunPanel } from "./panel";
import { isMatch } from "./query";
import { type Feed, readRuns } from "./read";
import { COLUMNS } from "./columns";
import { RunRow } from "./row";
import { SearchField } from "./search-field";

/** More stay out of the document: the list then goes on at an address of its own. */
const MOST = 300;
const SOON_MS = 5_000;
const LATER_MS = 30_000;
/** Near enough to the top to see a row come in. */
const TOP_PX = 120;

const wide = () => matchMedia("(width >= 80rem)").matches;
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
  const rest = next && last ? rows.filter(({ id, created_ms }) => created_ms < last.created_ms || (created_ms === last.created_ms && id < last.id)) : [];
  return [...first, ...rest];
}

export function RunList({ initial, at: serverAt, filter, narrow }: { initial: Feed; /** When the server read it. */ at: number; filter: RunsFilter; narrow: string | null }) {
  const router = useRouter();
  const zone = useZone();
  const [feed, setFeed] = useState(initial);
  const [at, setAt] = useState(serverAt);
  /** An answer with runs that are not in the list yet, while the reader is further down. */
  const [waiting, setWaiting] = useState<Feed | null>(null);
  const [fresh, setFresh] = useState<ReadonlySet<string>>(new Set());
  const [since, setSince] = useState<number | null>(null);
  const [ended, setEnded] = useState(false);
  // The address and not `filter`: what Back brings again is the page as the server made it, before the choice.
  const params = useSearchParams();
  const [chosen, setChosen] = useState(() => params.get("run"));
  const [typed, setTyped] = useState("");
  const [older, startOlder] = useTransition();
  const list = useRef<HTMLDivElement>(null);
  const feedNow = useRef(feed);
  feedNow.current = feed;

  const words = useDeferredValue(typed.trim());
  const rows = useMemo(() => (words && words !== filter.q ? feed.runs.filter((run) => isMatch(run, words)) : feed.runs), [feed.runs, words, filter.q]);
  const run = rows.find(({ id }) => id === chosen) ?? rows[0];
  const axis = useMemo(() => {
    const lengths = rows.map((row) => Math.max(tookOf(row) ?? 0, row.usual_ms ?? 0, row.state === "active" && row.jobs?.some(([, , , start]) => start !== null) ? at - row.queued_ms : 0)).filter((length) => length > 0);
    // The longest tenth runs past the end, and in a short list at least the longest one.
    lengths.sort((a, b) => a - b);
    return axisFor(lengths.length < 5 ? lengths : lengths.slice(0, -Math.ceil(lengths.length / 10)), { ticks: 4 });
  }, [rows, at]);
  const single = Boolean(filter.repository);
  const live = feed.runs.some(isUnderWay);

  const take = useCallback((next: Feed) => {
    const known = new Set(feedNow.current.runs.map(({ id }) => id));
    setFresh(new Set(next.runs.filter(({ id }) => !known.has(id)).map(({ id }) => id)));
    setFeed((was) => ({ ...next, runs: mergeInto(was.runs, next), next: was.runs.length > next.runs.length ? was.next : next.next, waits: { ...was.waits, ...next.waits } }));
    setWaiting(null);
  }, []);

  useEffect(() => {
    if (ended) return;
    let gone = false;
    let failures = 0;
    let timer: ReturnType<typeof setTimeout>;
    const look = async () => {
      if (document.visibilityState !== "visible") return;
      const answer = await readRuns(get, filter, narrow);
      if (gone) return;
      if (answer.ok) {
        failures = 0;
        setSince(null);
        setAt(now());
        const known = new Set(feedNow.current.runs.map(({ id }) => id));
        const news = answer.value.runs.some(({ id }) => !known.has(id));
        if (!news || scrollY < TOP_PX) take(answer.value);
        else {
          // What is on the screen goes on; the new ones wait above.
          setWaiting(answer.value);
          setFeed((was) => ({ ...was, runs: mergeInto(was.runs, { ...answer.value, runs: answer.value.runs.filter(({ id }) => known.has(id)) }), waits: { ...was.waits, ...answer.value.waits } }));
        }
      } else if (answer.error.status === 401) return setEnded(true);
      // One lost answer is mended before anybody would have read about it.
      else if (++failures > 1) setSince((was) => was ?? now());
      plan();
    };
    const plan = () => {
      clearTimeout(timer);
      timer = setTimeout(look, feedNow.current.runs.some(isUnderWay) ? SOON_MS : LATER_MS);
    };
    const seen = () => {
      clearTimeout(timer);
      void look();
    };
    plan();
    document.addEventListener("visibilitychange", seen);
    return () => {
      gone = true;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", seen);
    };
  }, [filter, narrow, live, ended, take]);

  function choose(id: string) {
    setChosen(id);
    history.replaceState(null, "", runsHref({ ...filter, run: id }));
  }

  function move(by: number) {
    // In the order they are shown in, which is not the order of time.
    const shown = [...(list.current?.querySelectorAll<HTMLElement>("[data-run]") ?? [])];
    const from = document.activeElement?.closest<HTMLElement>("[data-run]") ?? (wide() ? shown.find((row) => row.dataset.run === run?.id) : undefined);
    const next = shown[Math.min(shown.length - 1, Math.max(0, from ? shown.indexOf(from) + by : 0))];
    if (!next) return;
    next.querySelector("a")?.focus({ preventScroll: true });
    next.scrollIntoView({ block: "nearest" });
    if (wide()) choose(next.dataset.run!);
  }
  useShortcut("j", "Next run", () => move(1), { action: false });
  useShortcut("k", "Previous run", () => move(-1), { action: false });
  useShortcut("ArrowDown", null, () => move(1));
  useShortcut("ArrowUp", null, () => move(-1));
  const error = run && errorHref(run);
  useShortcut("e", "Open the error of the selected run", () => {
    if (!error) return;
    going();
    router.push(error);
  }, { on: Boolean(error) });

  function press(event: MouseEvent) {
    const row = (event.target as Element).closest<HTMLElement>("[data-run]");
    // Links do what links do, and somebody who marks text wants the text.
    if (!row || (event.target as Element).closest("a, button") || getSelection()?.toString()) return;
    if (wide()) return choose(row.dataset.run!);
    going();
    router.push(runHref(row.dataset.run!));
  }

  const more = feed.next && runsHref({ ...filter, run: undefined, after: feed.next });
  const showOlder = () =>
    startOlder(async () => {
      const answer = await readRuns(get, { ...filter, after: feed.next! }, narrow);
      if (!answer.ok) return toast("failed", `Could not read older runs. ${answer.error.message}`);
      const known = new Set(feedNow.current.runs.map(({ id }) => id));
      const added = answer.value.runs.filter(({ id }) => !known.has(id));
      setFeed((was) => ({ runs: [...was.runs, ...added], next: answer.value.next, among: was.among === null ? null : was.among + (answer.value.among ?? 0), waits: { ...was.waits, ...answer.value.waits } }));
    });
  const news = waiting ? waiting.runs.filter(({ id }) => !feed.runs.some((each) => each.id === id)).length : 0;

  return (
    <div className="grid flex-1 grid-cols-[minmax(0,1fr)] xl:grid-cols-[minmax(0,1fr)_23rem]" data-stale={since || ended ? "" : undefined}>
      <div className="flex min-w-0 flex-col xl:border-r">
        <SearchField filter={filter} onType={setTyped} />
        <Says filter={filter} among={feed.among} found={rows.length} typed={words && words !== filter.q ? words : ""} of={feed.runs.length} since={since} ended={ended} />
        <div className={cn("sticky top-(--sticky-top) z-10 grid h-7 items-center gap-x-4 border-y bg-well px-(--gutter) text-2xs text-faint max-lg:hidden", COLUMNS)} aria-hidden="true">
          <span />
          <span>{single ? "Branch" : "Repository"}</span>
          <span>Change</span>
          <Ruler {...axis} />
          <span className="text-right">Time</span>
          <span className="text-right xl:max-2xl:hidden">Started</span>
        </div>
        {news ? (
          <div className="sticky top-[calc(var(--sticky-top)+2.5rem)] z-10 h-0 text-center">
            <Button
              size="sm"
              variant="primary"
              className="arrive shadow-overlay"
              onClick={() => {
                take(waiting!);
                scrollTo({ top: 0 });
              }}
            >
              <ArrowUpIcon className="size-3.5" />
              {count(news, "new run")}
            </Button>
          </div>
        ) : null}
        <div ref={list} onClick={press} className="max-lg:border-t">
          {byDay(rows, at, zone).map(({ label, runs }) => (
            <section key={label} aria-label={label} className={rows.length > 50 ? "[contain-intrinsic-size:auto_2000px] [content-visibility:auto]" : ""}>
              <h2 className="flex h-8 items-center gap-2 border-b px-(--gutter) text-xs text-muted-foreground">
                {label} <span className="text-faint">{runs.length}</span>
              </h2>
              <ul>
                {runs.map((each) => (
                  <RunRow key={each.id} run={each} wait={feed.waits[each.id]} first={serverAt} axis={axis} selected={each === run} single={single} fresh={fresh.has(each.id)} />
                ))}
              </ul>
            </section>
          ))}
        </div>
        {rows.length ? null : <p className="px-(--gutter) py-10 text-muted-foreground">None of these runs matches “{words}”.</p>}
        <div className="flex flex-wrap items-center gap-3 px-(--gutter) py-4 text-xs text-faint">
          {filter.after ? (
            <Link href={runsHref({ ...filter, after: undefined, run: undefined })} className={buttonVariants({ size: "sm" })}>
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
          ) : (
            "These are the oldest runs."
          )}
        </div>
      </div>
      {run ? <RunPanel key={run.id} run={run} wait={feed.waits[run.id]} at={at} first={serverAt} /> : <div className="max-xl:hidden" />}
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
