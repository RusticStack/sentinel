"use client";
import { useRouter } from "next/navigation";
import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { get } from "@/api/browser";
import { logChunks } from "@/api/live";
import type { AttemptId, FailureReason, LogPage as Page, RunEvent } from "@/api/types";
import { CopyButton } from "@/components/run/copy-button";
import { LOG_TIMES_COOKIE as TIMES_COOKIE, LOG_WRAP_COOKIE as WRAP_COOKIE, remember } from "@/components/shell/cookies";
import { TopBar } from "@/components/shell/top-bar";
import { LiveGlyph, StateGlyph, StateWord } from "@/components/state";
import { Elapsed, NotLive } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";
import { XIcon } from "@/components/ui/icons";
import type { MenuEntry } from "@/components/ui/menu-button";
import type { LogStep } from "@/features/logs/document";
import type { Points } from "@/features/logs/outline";
import { type Given, LogStore, type Selection, type Spot } from "@/features/logs/store";
import { useSearch } from "@/features/logs/use-search";
import { placeOf, refOf } from "@/features/runs/names";
import { useRun } from "@/features/runs/use-run";
import { clock, count } from "@/lib/format";
import { logDownloadHref, logHref, runHref, runsHref } from "@/lib/routes";
import { isLive } from "@/lib/states";
import { cn } from "@/lib/utils";
import { say } from "@/components/form/messages";
import { LogMap } from "./log-map";
import { type Finding, LogRail, StepMark } from "./log-rail";
import { LogToolbar } from "./log-toolbar";
import { LogView } from "./log-view";

export interface LogPageProps {
  initial: RunEvent;
  attempt: AttemptId;
  job: string;
  /** The job has run again since. */
  earlier: boolean;
  steps: LogStep[];
  points: Points;
  complete: boolean;
  expired: number | null;
  given: Given | null;
  nonce: string | undefined;
  open: number[];
  start: "start" | "end" | Spot;
  selection: Selection | null;
  search: string;
  reason: FailureReason | null;
  error: Spot | null;
  findings: Finding[];
  /** What the reader has chosen before. Without a choice lines are wrapped on a phone. */
  look: { wrap: boolean | null; times: boolean; phone: boolean };
}

export function LogPage({ initial, attempt, job: name, earlier, steps, points, complete, expired, given, nonce, open, start, selection, search: text, reason, error, findings, look }: LogPageProps) {
  const router = useRouter();
  const { snapshot } = useRun(initial);
  const { run } = snapshot;
  const job = earlier ? null : (run.jobs.find((each) => each.attempt === attempt) ?? null);
  const live = job !== null && !job.terminal;
  const [store] = useState(
    () =>
      new LogStore({
        attempt,
        steps,
        live,
        complete,
        points,
        given,
        open,
        start,
        selection,
        read: (path, signal) => get<Page>(path, signal),
        follow: logChunks,
        say,
      }),
  );
  useSyncExternalStore(store.subscribe, store.version, store.version);
  useEffect(() => {
    if (expired !== null) return;
    store.start();
    return () => store.stop();
  }, [store, expired]);

  const port = useRef<HTMLDivElement>(null);
  const [wrap, setWrap] = useState(look.wrap ?? look.phone);
  const [times, setTimes] = useState(look.times);
  useEffect(() => {
    if (look.wrap === null && matchMedia("(width < 48rem)").matches) setWrap(true);
  }, [look.wrap]);
  const search = useSearch(attempt, store, text);

  // A link to another line of this same log arrives as new props.
  const spot = typeof start === "object" ? `${start.seq}.${start.row}` : "";
  const shown = useRef(spot);
  useEffect(() => {
    if (shown.current === spot) return;
    shown.current = spot;
    const [seq, row] = spot.split(".").map(Number);
    if (seq) void store.show({ seq, row: row! }, { select: selection });
  }, [store, spot, selection]);

  // The address always names the selected lines, without a history entry for each.
  const chosen = store.selection;
  const touched = useRef(chosen);
  useEffect(() => {
    if (touched.current === chosen) return;
    touched.current = chosen;
    const range = store.range();
    history.replaceState(null, "", logHref(run.id, attempt, range ? { ...range[0], to: chosen!.from === chosen!.to ? undefined : range[1] } : undefined));
  }, [store, chosen, run.id, attempt]);

  // What the steps came to is known once the job has reported.
  const over = job?.terminal ?? false;
  const wasOver = useRef(over);
  useEffect(() => {
    if (over && !wasOver.current) router.refresh();
    wasOver.current = over;
  }, [over, router]);

  const hrefOf = useCallback((at: Spot) => logHref(run.id, attempt, at), [run.id, attempt]);
  const running = live ? (store.doc.sections.findLast(({ tail }) => tail)?.step ?? store.points.at(-1)?.[4] ?? null) : null;
  const leased = job?.timestamps.leased_ms ?? null;
  const since = Math.min(leased ?? Number.POSITIVE_INFINITY, store.points[0]?.[3] ?? Number.POSITIVE_INFINITY);
  const empty = store.complete && !store.points.length && store.doc.sections.every(({ window }) => !window?.lines.length);
  const toError = error && (() => void store.show(error));
  const onStep = useCallback(
    (step: number) => {
      store.toStep(step);
      port.current?.focus({ preventScroll: true });
    },
    [store],
  );
  /** The failure itself: its own reason knows its line better. */
  const isError = useCallback((finding: Finding) => finding.seq === error?.seq || (reason?.path != null && finding.place === `${reason.path}:${reason.line}`), [error, reason]);
  const onFinding = useCallback((finding: Finding) => void store.show(error && isError(finding) ? error : { seq: finding.seq, row: 0 }), [store, error, isError]);
  const errors = [...(error ? [error.seq] : []), ...findings.flatMap((finding) => (finding.severity === "error" && !(error && isError(finding)) ? [finding.seq] : []))];
  const matches = useMemo(() => search.found?.matches.map(({ seq }) => seq) ?? [], [search.found]);

  const menus: { label: string; items: MenuEntry[] }[] = [
    { label: "Steps", items: steps.map((step) => ({ label: step.id, icon: <StepMark step={step} running={running === step.index} />, hint: step.duration_ns === undefined ? undefined : clock(step.duration_ns / 1e6), onSelect: () => onStep(step.index) })) },
    { label: "Found", items: findings.every((finding) => error && isError(finding)) ? [] : findings.map((finding) => ({ label: finding.message.split("\n")[0]!, icon: <StateGlyph state={finding.severity === "error" ? "failed" : "warning"} size={12} />, onSelect: () => onFinding(finding) })) },
    { label: "Jobs", items: run.jobs.length > 1 ? run.jobs.map((each) => ({ label: each.name, icon: <StateGlyph state={each.state} size={12} />, ...(each.attempt ? { href: logHref(run.id, each.attempt) } : { disabled: true }) })) : [] },
  ].filter(({ items }) => items.length);

  const removed = expired ?? store.expiredAt;
  return (
    <div data-stale={store.lostAt === null ? undefined : ""} className="flex h-dvh min-h-80 flex-col md:h-[calc(100dvh-1rem)]">
      <TopBar trail={[{ label: "Runs", href: runsHref() }, { label: placeOf(run), href: runsHref({ repository: placeOf(run) }) }, { label: refOf(run), href: runHref(run.id) }]} page={`Log of ${name}`} heading>
        <JobState job={job} />
      </TopBar>
      {removed !== null ? (
        <Nothing title="This log was removed">Its storage time was over on {new Date(removed).toISOString().slice(0, 10)}. The run and its results stay.</Nothing>
      ) : store.refused ? (
        <Nothing title={store.refused.status === 404 ? "This job has no log" : "Reading has stopped"}>
          {store.refused.status === 401 ? "Your session has ended. Reload the page to sign in again." : store.refused.status === 404 ? "It ended before it wrote anything, or its log was never stored." : store.refused.message}
        </Nothing>
      ) : (
        <div className="flex min-h-0 flex-1">
          <LogRail run={run.id} jobs={run.jobs} attempt={attempt} steps={steps} running={running} current={store.seen().step} findings={findings} onStep={onStep} onFinding={onFinding} />
          <div className="relative flex min-w-0 flex-1 flex-col">
            <LogToolbar
              search={search}
              wrap={wrap}
              onWrap={(on) => {
                setWrap(on);
                remember(WRAP_COOKIE, on ? "1" : "0");
              }}
              times={times}
              onTimes={(on) => {
                setTimes(on);
                remember(TIMES_COOKIE, on ? "1" : "");
              }}
              following={live && !store.complete ? store.following : null}
              onFollow={(on) => (on ? void store.toEnd() : store.unfollow())}
              onError={toError}
              download={store.points.length || !empty ? logDownloadHref(run.id, attempt) : null}
              menus={menus}
              onLeave={() => port.current?.focus({ preventScroll: true })}
            />
            <div className="flex min-h-0 flex-1">
              <LogView
                ref={port}
                store={store}
                opens={given && typeof start === "object" ? start : null}
                nonce={nonce}
                label={`Log of ${name}`}
                steps={steps}
                running={running}
                error={error && reason ? reason.log_line : null}
                wrap={wrap}
                times={times}
                since={Number.isFinite(since) ? since : null}
                needle={search.found?.needle ?? ""}
                hrefOf={hrefOf}
                foot={<Foot store={store} live={live} empty={empty} />}
              />
              <LogMap store={store} since={Number.isFinite(since) ? since : 0} errors={errors} matches={matches} />
            </div>
            <p id="log-keys" className="sr-only">
              Home and End go to the first and the last line. Enter selects a line, the arrow keys then move the selection and with Shift extend it, Escape ends it.
            </p>
            <Selected store={store} />
            {store.lostAt === null ? null : (
              <p role="alert" className={cn(BAR, "text-xs text-warn", chosen ? "bottom-16" : "bottom-4")}>
                <NotLive since={store.lostAt} busy={store.link === "busy"} />
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function JobState({ job }: { job: RunEvent["run"]["jobs"][number] | null }) {
  if (!job) return <span className="text-xs text-muted-foreground">An earlier attempt</span>;
  const { leased_ms, terminal_ms } = job.timestamps;
  const live = isLive(job.state);
  return (
    <span className="flex items-center gap-2 text-xs">
      {live ? <LiveGlyph state={job.state} since={leased_ms} usual={job.usual_ms} /> : <StateGlyph state={job.state} />}
      <StateWord state={job.state} className="max-sm:sr-only" />
      <span className={live ? "text-live" : "text-muted-foreground"}>{leased_ms === null ? null : live ? <Elapsed since={leased_ms} /> : terminal_ms === null ? null : clock(terminal_ms - leased_ms)}</span>
    </span>
  );
}

/** Under the last line: whether there is more to come. */
function Foot({ store, live, empty }: { store: LogStore; live: boolean; empty: boolean }): ReactNode {
  if (store.link === "overdue") return <span className="text-warn">The worker was lost. Its log has no end.</span>;
  if (store.complete) return empty ? "The job wrote nothing." : store.gaps.length ? <span className="text-warn">End of the log. Some of it was lost; the log marks where.</span> : "End of the log.";
  if (!live) return null;
  if (!store.points.length && store.doc.sections.every(({ window }) => !window?.lines.length)) return "The job has not written anything yet.";
  return store.doc.sections.some(({ tail }) => tail) ? (
    <>
      <StateGlyph state="running" size={12} className="mt-0.75" /> New lines appear here.
    </>
  ) : null;
}

const BAR = "absolute left-1/2 z-10 flex max-w-[calc(100%-2rem)] -translate-x-1/2 items-center rounded-lg bg-popover px-3 py-2 shadow-overlay";

function Selected({ store }: { store: LogStore }) {
  const range = store.range();
  if (!range) return null;
  const [first, last] = range.map((spot) => store.lineAt(spot)?.number);
  const lines = first && last ? last - first + 1 : null;
  return (
    <section aria-label="Selected lines" className={cn(BAR, "bottom-4 gap-1 py-1! pr-1! text-xs")}>
      <span className="mr-2 min-w-0 truncate">{!first ? "Selected lines" : lines === 1 || !last ? `Line ${first.toLocaleString("en")}` : `${first.toLocaleString("en")} to ${last.toLocaleString("en")}`}{lines && lines > 1 ? <span className="max-sm:hidden">, {count(lines, "line")}</span> : null}</span>
      <CopyButton
        size="sm"
        variant="ghost"
        text={async () => {
          const text = await store.selectedText();
          if (text === null) throw new Error("These lines could not be read.");
          return text;
        }}
      >
        Copy text
      </CopyButton>
      <CopyButton size="sm" variant="ghost" text={async () => location.href}>
        Copy link
      </CopyButton>
      <Button variant="ghost" size="icon-sm" aria-label="Select nothing" onClick={() => store.select(null)}>
        <XIcon className="size-4" />
      </Button>
    </section>
  );
}

const Nothing = ({ title, children }: { title: string; children: ReactNode }) => (
  <div role="status" className="flex flex-1 flex-col items-center justify-center gap-1 px-(--gutter) pb-24 text-center">
    <p className="font-medium">{title}</p>
    <p className="max-w-[52ch] text-muted-foreground">{children}</p>
  </div>
);
