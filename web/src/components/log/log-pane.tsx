"use client";
import { type ReactNode, useEffect, useEffectEvent, useMemo, useRef, useState, useSyncExternalStore } from "react";
import type { Finding, Opened } from "@/api/aggregate";
import { get } from "@/api/browser";
import { logChunks } from "@/api/live";
import type { AttemptId, FailureReason, Job, LogPage as Page } from "@/api/types";
import { say } from "@/components/form/messages";
import { CopyButton } from "@/components/run/copy-button";
import { LOG_TIMES_COOKIE as TIMES_COOKIE, LOG_WRAP_COOKIE as WRAP_COOKIE, remember } from "@/components/shell/cookies";
import { StateGlyph } from "@/components/state";
import { Elapsed, NotLive } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";
import { XIcon } from "@/components/ui/icons";
import type { MenuEntry } from "@/components/ui/menu-button";
import type { LogStep } from "@/features/logs/document";
import { SERVICE_LOG } from "@/features/logs/services";
import { type LogLook, LogStore, type Spot } from "@/features/logs/store";
import { useSearch } from "@/features/logs/use-search";
import { clock, count } from "@/lib/format";
import { jobHref, logTextHref, stepHash } from "@/lib/routes";
import { lookOf, stateLabel } from "@/lib/states";
import { cn } from "@/lib/utils";
import { LogMap } from "./log-map";
import { LogToolbar } from "./log-toolbar";
import { LogView } from "./log-view";

export interface LogPaneProps {
  run: string;
  job: Job;
  /** What the job runs in, where the reader may see the pipeline. */
  image: string | undefined;
  /** The names of the containers beside it, where the reader may see the pipeline. */
  services: string[];
  attempt: AttemptId;
  /** What the log opens with. A later one, read once the job is over, knows more of its steps and its failure. */
  opened: Opened;
  /** Null of an earlier attempt, and of a job that did not fail. */
  reason: FailureReason | null;
  look: LogLook;
  /** What the address asks to mark. */
  search: string;
  nonce: string | undefined;
}

/** The steps of an attempt with what they wrote, in one document. */
export function LogPane({ run, job, image, services, attempt, opened, reason, look, search: text, nonce }: LogPaneProps) {
  const { steps, given, expired, findings, error, asked, services_ended: ended } = opened;
  const live = !opened.earlier && job.attempt === attempt && !job.terminal;
  const start = opened.goal ?? (live ? "end" : "start");
  const [store] = useState(
    () =>
      new LogStore({
        attempt,
        steps,
        live,
        complete: opened.complete,
        points: opened.points,
        given,
        open: opened.open,
        start,
        selection: asked && { from: asked, to: asked },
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
  const [full, setFull] = useState(false);
  useEffect(() => {
    if (!full) return;
    // What Escape ends first, a menu, a search or a selection, has taken the key.
    const leave = (event: KeyboardEvent) => event.key === "Escape" && !event.defaultPrevented && setFull(false);
    document.addEventListener("keydown", leave);
    return () => document.removeEventListener("keydown", leave);
  }, [full]);
  useEffect(() => {
    if (look.wrap === null && matchMedia("(width < 48rem)").matches) setWrap(true);
  }, [look.wrap]);
  const search = useSearch(attempt, store, text);

  // Once the job has failed, the error is where the log goes.
  const goal = opened.goal ? `${opened.goal.seq}.${opened.goal.row}` : "";
  const shown = useRef(goal);
  useEffect(() => {
    if (shown.current === goal) return;
    shown.current = goal;
    const [seq, row] = goal.split(".").map(Number);
    if (seq) void store.show({ seq, row: row! });
  }, [store, goal]);

  // The browser alone knows the part of the address that names lines or a step.
  const go = useEffectEvent(() => {
    const step = steps.find(({ id }) => stepHash(id) === location.hash);
    if (step) store.toStep(step.index);
    else void linesOf(location.hash, attempt).then((lines) => lines && store.show(lines.from, { select: lines }));
  });
  useEffect(() => {
    if (expired !== null) return;
    const follow = () => go();
    follow();
    addEventListener("hashchange", follow);
    return () => removeEventListener("hashchange", follow);
  }, [store, attempt, expired]);

  // The address always names the selected lines, without a history entry for each. A line belongs to one attempt, so
  // the address names that too: the job may run again.
  const chosen = store.selection;
  const touched = useRef(chosen);
  useEffect(() => {
    if (touched.current === chosen) return;
    touched.current = chosen;
    const lines = store.range()?.map((spot) => store.lineAt(spot)?.number);
    if (!lines) history.replaceState(null, "", jobHref(run, job.id, { attempt: new URLSearchParams(location.search).get("attempt") }));
    else if (lines[0] && lines[1]) history.replaceState(null, "", jobHref(run, job.id, { attempt, lines: [lines[0], lines[1]] }));
  }, [store, chosen, run, job.id, attempt]);

  const running = live ? (store.doc.sections.findLast(({ tail }) => tail)?.step ?? store.points.at(-1)?.[4] ?? null) : null;
  const leased = job.attempt === attempt ? job.timestamps.leased_ms : null;
  const since = Math.min(leased ?? Number.POSITIVE_INFINITY, store.points[0]?.[3] ?? Number.POSITIVE_INFINITY);
  const empty = store.complete && !store.points.length && store.doc.sections.every(({ window }) => !window?.lines.length);
  const stepAddress = (step: string) => jobHref(run, job.id, { attempt, step });
  const onStep = ({ index, id }: LogStep) => {
    store.toStep(index);
    if (!chosen) history.replaceState(null, "", stepAddress(id));
    port.current?.focus({ preventScroll: true });
  };
  /** The failure itself: its own reason knows its line better. */
  const isError = (finding: Finding) => finding.seq === error?.seq || (reason?.path != null && finding.place === `${reason.path}:${reason.line}`);
  const others = findings.filter((finding) => !(error && isError(finding)));
  const errors = [...(error ? [error.seq] : []), ...others.flatMap(({ severity, seq }) => (severity === "error" ? [seq] : []))];
  const matches = useMemo(() => search.found?.matches.map(({ seq }) => seq) ?? [], [search.found]);

  // The worker writes the end of a service's log below the step that failed, and that of one that ended early always.
  const written = [...new Set([...(reason ? services : []), ...ended])];
  const toService = (name: string) => search.setText(`${SERVICE_LOG}${name}:`);

  const menus: { label: string; items: MenuEntry[] }[] = [
    { label: "Steps", items: steps.length > 1 ? steps.map((step) => ({ label: step.id, icon: <StepMark step={step} running={running === step.index} />, hint: step.duration_ns === undefined ? undefined : clock(step.duration_ns / 1e6), onSelect: () => onStep(step) })) : [] },
    { label: "Services", items: written.map((name) => ({ label: name, hint: ended.includes(name) ? "Ended early" : undefined, onSelect: () => toService(name) })) },
    { label: "Found", items: others.map(({ severity, message, seq }) => ({ label: message, icon: <StateGlyph state={severity === "error" ? "failed" : "warning"} size={12} />, onSelect: () => void store.show({ seq, row: 0 }) })) },
  ].filter(({ items }) => items.length);

  const removed = expired ?? store.expiredAt;
  if (removed !== null) return <Nothing title="This log was removed">Its storage time was over on {new Date(removed).toISOString().slice(0, 10)}. The run and its results stay.</Nothing>;
  if (store.refused) {
    return (
      <Nothing title={store.refused.status === 404 ? "This job has no log" : "Reading has stopped"}>
        {store.refused.status === 401 ? "Your session has ended. Reload the page to sign in again." : store.refused.status === 404 ? "It ended before it wrote anything, or its log was never stored." : store.refused.message}
      </Nothing>
    );
  }
  return (
    <div data-stale={store.lostAt === null ? undefined : ""} data-full={full ? "" : undefined} className={cn("flex min-h-0 min-w-0 flex-col", full ? "fixed inset-0 z-50 bg-background" : "relative flex-1 max-md:h-[calc(100dvh-3rem)] max-md:flex-none")}>
      {ended.length && lookOf(job.state) !== "infra" ? (
        <p className={cn("flex flex-wrap items-baseline gap-x-2 border-b px-(--gutter) py-2 text-xs [overflow-wrap:anywhere]", reason ? "bg-warn-tint" : "text-muted-foreground")}>
          The {ended.length === 1 ? "service" : "services"} {both(ended)} ended before the job did.
          {ended.map((name) => (
            <button key={name} type="button" onClick={() => toService(name)} className="text-foreground underline decoration-line-strong underline-offset-3 hover:decoration-current">
              {ended.length === 1 ? "See its log" : `See the log of ${name}`}
            </button>
          ))}
        </p>
      ) : null}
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
          remember(TIMES_COOKIE, on ?? "");
        }}
        full={full}
        onFull={(on) => {
          setFull(on);
          port.current?.focus({ preventScroll: true });
        }}
        following={live && !store.complete ? store.following : null}
        onFollow={(on) => (on ? void store.toEnd() : store.unfollow())}
        onError={error && (() => void store.show(error))}
        text={store.points.length || !empty ? { file: logTextHref(run, attempt), raw: logTextHref(run, attempt, true) } : null}
        menus={menus}
        onLeave={() => port.current?.focus({ preventScroll: true })}
      />
      <div className="log-frame relative flex min-h-0 flex-1">
        <LogView
          ref={port}
          store={store}
          opens={given && typeof start === "object" ? start : null}
          nonce={nonce}
          label={`Log of ${job.name}`}
          steps={steps}
          stepAddress={stepAddress}
          running={running}
          error={error && reason ? reason.log_line : null}
          wrap={wrap}
          times={times}
          since={Number.isFinite(since) ? since : null}
          needle={search.found?.needle ?? ""}
          foot={<Foot finalizer={opened.finalizer} store={store} live={live} empty={empty} preparing={lookOf(job.state) === "preparing" ? { image, since: job.timestamps.leased_ms } : null} />}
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
  );
}

/** The lines that `#24` or `#24-31` names, by their place in the log. Null where it names none, or one that is not there. */
async function linesOf(hash: string, attempt: AttemptId): Promise<{ from: Spot; to: Spot } | null> {
  const [, first, last] = /^#(\d{1,15})(?:-(\d{1,15}))?$/.exec(hash) ?? [];
  if (!first) return null;
  const spotOf = async (line: string): Promise<Spot | null> => {
    const page = await get<Page>(`/api/v1/attempts/${attempt}/logs?line=${line}&limit=1`);
    return page.ok && page.value.frames[0] && page.value.first_line !== null ? { seq: page.value.frames[0].seq, row: Math.max(0, Number(line) - page.value.first_line) } : null;
  };
  const [from, to] = await Promise.all([spotOf(first), last ? spotOf(last) : null]);
  return from && { from, to: to ?? from };
}

/** A step's own mark. While nothing has been reported about it, only that it runs is known. */
const StepMark = ({ step, running }: { step: LogStep; running: boolean }) => (
  <span className="flex w-3 shrink-0 justify-center">{step.outcome || running ? <StateGlyph state={step.outcome ?? "running"} size={12} label={step.outcome ? stateLabel(step.outcome, step.allowed) : "Running"} /> : <span className="size-1 rounded-full bg-trace" />}</span>
);

/** Under the last line: whether there is more to come. */
function Foot({ finalizer, store, live, empty, preparing }: { finalizer: string; store: LogStore; live: boolean; empty: boolean; preparing: { image: string | undefined; since: number | null } | null }): ReactNode {
  if (store.link === "overdue") return <span className="text-warn">The worker was lost. Its log has no end.</span>;
  if (store.complete && finalizer) return <span className="[overflow-wrap:anywhere]">{`${finalizer.charAt(0).toUpperCase()}${finalizer.slice(1)}. That does not change the job's result.`}</span>;
  if (store.complete) return empty ? "The job wrote nothing." : store.gaps.length ? <span className="text-warn">End of the log. Some of it was lost; the log marks where.</span> : "End of the log.";
  if (!live) return null;
  if (!store.points.length && store.doc.sections.every(({ window }) => !window?.lines.length)) {
    if (!preparing) return "The job has not written anything yet.";
    return (
      <span className="[overflow-wrap:anywhere]">
        The job is being set up{preparing.since !== null ? <>, for <Elapsed since={preparing.since} words /> now</> : null}: its code, the image{preparing.image ? ` ${preparing.image.split("@")[0]}` : ""} and its caches.
      </span>
    );
  }
  return store.doc.sections.some(({ tail }) => tail) ? (
    <>
      <StateGlyph state="running" size={12} className="mt-0.75" /> New lines appear here.
    </>
  ) : null;
}

const both = (names: string[]) => names.join(", ").replace(/, ([^,]*)$/, " and $1");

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

export const Nothing = ({ title, children }: { title: string; children: ReactNode }) => (
  <div role="status" className="flex flex-1 flex-col items-center justify-center gap-1 px-(--gutter) py-16 text-center">
    <p className="font-medium">{title}</p>
    <p className="max-w-[52ch] text-muted-foreground">{children}</p>
  </div>
);
