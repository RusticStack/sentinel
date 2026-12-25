"use client";
import { Link } from "@/ui/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import type { Fault } from "@/api/loaded";
import type { StepOutcome } from "@/api/types";
import { duration, shortId } from "@/lib/format";
import { logHref, runHref } from "@/lib/routes";
import { Button } from "@/ui/button";
import { stateLabel } from "@/lib/states";
import { StateMark } from "@/ui/state";
import { useShortcut } from "@/ui/shortcuts";
import { say, toast } from "@/ui/toast";
import { LogSearch } from "./log-search";
import { LogView, type Start, type Status } from "./view";
import { type Line, visibleText } from "./window";

export interface LogStep {
  index: number;
  id: string;
  /** Known once the attempt has settled. */
  outcome?: StepOutcome;
  exit_code?: number;
  duration_ns?: number;
}

export interface LogPageProps {
  run: string;
  attempt: string;
  job: string;
  /** The job's state, or null when this is an earlier attempt whose own state is not kept. */
  state: string | null;
  unfinished: boolean;
  steps: LogStep[];
  start: Start;
  search: string;
}

export function LogPage({ run, attempt, job, state, unfinished, steps, start, search }: LogPageProps) {
  const router = useRouter();
  const port = useRef<HTMLDivElement>(null);
  const [view, setView] = useState<LogView | null>(null);
  const [status, setStatus] = useState<Status | null>(null);
  const [selected, setSelected] = useState<Line | null>(null);
  const [refused, setRefused] = useState<Fault | null>(null);

  const names = useRef(steps);
  const stepName = useCallback((index: number) => names.current.find((step) => step.index === index)?.id ?? `Step ${index}`, []);

  // One view per attempt; the page is keyed by it.
  const first = useRef({ start, growing: unfinished });
  useEffect(() => {
    const made = new LogView(port.current!, {
      attempt,
      ...first.current,
      stepName,
      hrefOf: (line) => logHref(run, attempt, line),
      onStatus: setStatus,
      onSelect: setSelected,
      onRefused: setRefused,
      say,
    });
    setView(made);
    return () => made.destroy();
  }, [run, attempt, stepName]);

  // A link to another line of this same log arrives as new props.
  const spot = typeof start === "object" ? `${start.seq}.${start.row}` : "";
  const shownSpot = useRef(spot);
  useEffect(() => {
    if (!view || shownSpot.current === spot) return;
    shownSpot.current = spot;
    const [seq, row] = spot.split(".").map(Number);
    if (seq) void view.show(seq, row);
  }, [view, spot]);

  // The address always names the selected line, without a history entry for each.
  const touched = useRef(false);
  useEffect(() => {
    if (!selected && !touched.current) return;
    touched.current = true;
    history.replaceState(null, "", logHref(run, attempt, selected ?? undefined));
  }, [selected, run, attempt]);

  // The steps' results are settled once a live log ends.
  const ended = status?.ended ?? false;
  useEffect(() => {
    if (ended && unfinished) router.refresh();
  }, [ended, unfinished, router]);

  const following = status?.following ?? false;
  const toggleFollow = () => (following ? void view?.toStart() : void view?.toEnd());
  useShortcut("f", "Go to the newest line and follow it", () => void view?.toEnd());

  return (
    <main id="main" className="mx-auto flex min-h-[calc(100dvh-3rem)] max-w-page flex-col gap-3 px-4 lg:px-6 py-4 md:h-[calc(100dvh-3rem)]">
      <header className="flex flex-wrap items-center gap-x-6 gap-y-2">
        <div className="min-w-0">
          <nav aria-label="Breadcrumb" className="text-small text-quiet">
            <Link href="/" className="underline">
              Runs
            </Link>
            <span aria-hidden="true"> / </span>
            <Link href={runHref(run)} className="underline">
              Run {shortId(run).slice(4)}
            </Link>
          </nav>
          <h1 className="flex items-center gap-2 text-lead">
            {state ? <StateMark state={state} className="size-5" /> : null}
            <span className="min-w-0 break-words">Log of {job}</span>
            <span className="text-body font-normal text-quiet">{state ? stateLabel(state) : "An earlier attempt"}</span>
          </h1>
        </div>
        <div className="flex flex-wrap gap-3 md:ml-auto">
          <Button onClick={() => view?.toStart()}>First line</Button>
          <Button aria-pressed={unfinished ? following : undefined} className="aria-pressed:border-ink aria-pressed:bg-raised" onClick={unfinished ? toggleFollow : () => view?.toEnd()}>
            {unfinished ? (following ? "Following" : "Follow") : "Last line"}
          </Button>
        </div>
      </header>

      <div className="flex min-h-0 flex-1 flex-col gap-3 md:grid md:grid-cols-[13rem_minmax(0,1fr)] md:gap-5">
        <Steps steps={steps} current={status?.step ?? null} running={unfinished ? (status?.newest ?? null) : null} onGo={(index) => view?.toStep(index)} />
        <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-2">
          <LogSearch attempt={attempt} view={view} initial={search} stepName={stepName} />
          <StatusLine status={status} refused={refused} unfinished={unfinished} />
          <div
            ref={port}
            tabIndex={0}
            role="region"
            aria-label={`Log of ${job}`}
            aria-describedby="log-keys"
            className="log-port h-[60dvh] rounded-panel border border-line md:h-auto md:min-h-64 md:flex-1"
          />
          <p id="log-keys" className="sr-only">
            Home and End go to the first and the last line. Enter selects a line, the arrow keys then move the selection, Escape ends it.
          </p>
          {selected ? <Selected line={selected} href={logHref(run, attempt, selected)} step={stepName(selected.step)} onClose={() => view?.clearSelection()} /> : null}
        </div>
      </div>
    </main>
  );
}

/** `running`: the step whose output is the newest, while the attempt goes on. */
function Steps({ steps, current, running, onGo }: { steps: LogStep[]; current: number | null; running: number | null; onGo: (index: number) => void }) {
  if (!steps.length) return <div className="max-md:hidden" />;
  return (
    <nav aria-label="Steps" className="min-h-0 md:overflow-auto">
      <label className="flex items-center gap-3 md:hidden">
        <span className="font-semibold">Step</span>
        <select className="field" value={current ?? ""} onChange={(event) => onGo(Number(event.target.value))}>
          {current === null ? <option value="">Go to a step</option> : null}
          {steps.map(({ index, id, outcome }) => (
            <option key={index} value={index}>
              {id}
              {outcome ? ` (${stateLabel(outcome).toLowerCase()})` : ""}
            </option>
          ))}
        </select>
      </label>
      <ol className="space-y-0.5 max-md:hidden">
        {steps.map(({ index, id, outcome, exit_code, duration_ns }) => (
          <li key={index}>
            <button
              type="button"
              aria-current={current === index ? "step" : undefined}
              onClick={() => onGo(index)}
              className="flex w-full items-start gap-2 rounded-control px-2 py-1.5 text-left hover:bg-surface aria-[current]:bg-raised"
            >
              <StateMark state={outcome ?? (index === running ? "running" : "pending")} className="mt-[0.1875rem] size-4" />
              <span className="min-w-0 flex-1">
                <span className="block break-words">{id}</span>
                <span className="block text-small text-quiet">
                  {outcome ? stateLabel(outcome) : running === null ? "Result unknown" : index < running ? "Done, result not in yet" : index === running ? "Running" : "Not started"}
                  {exit_code ? ` with ${exit_code}` : null}
                  {duration_ns === undefined ? null : ` in ${duration(duration_ns / 1e6)}`}
                </span>
              </span>
            </button>
          </li>
        ))}
      </ol>
    </nav>
  );
}

function StatusLine({ status, refused, unfinished }: { status: Status | null; refused: Fault | null; unfinished: boolean }) {
  let text = "Reading the log…";
  let warn = false;
  if (refused) {
    warn = true;
    text =
      refused.status === 401
        ? "Reading has stopped: your session has ended. Reload the page to sign in again."
        : refused.status === 404
          ? "This attempt has no stored log."
          : `Reading has stopped: ${refused.message}.`;
  } else if (status?.expired) text = "This log was removed because its storage time is over. The run and its results stay.";
  else if (status?.link === "waiting") text = "The job has not printed anything yet.";
  else if (status?.link === "overdue") {
    warn = true;
    text = "The job is over, but its worker was lost before the end of the log arrived. The rest appears if the worker returns.";
  } else if (status && status.link !== "live") {
    warn = true;
    text = status.link === "busy" ? "The controller is busy. New lines continue on their own." : "The controller does not answer. Retrying; no line will be lost or repeated.";
  } else if (status?.empty) text = "The job printed nothing.";
  else if (status?.gaps) {
    warn = true;
    text = "Some output was never stored. The log marks where.";
  } else if (status) text = unfinished && !status.ended ? (status.following ? "Live. New lines appear at the end." : "Live. Follow to stay at the newest line.") : "The log is complete.";
  return (
    <p role="status" className={`min-h-5 text-small ${warn ? "text-warn" : "text-quiet"}`}>
      {text}
    </p>
  );
}

function Selected({ line, href, step, onClose }: { line: Line; href: string; step: string; onClose: () => void }) {
  const copy = (what: string, text: string) =>
    navigator.clipboard?.writeText(text).then(
      () => toast("done", `${what} copied.`),
      () => toast("failed", "The browser did not allow copying."),
    ) ?? toast("failed", "The browser allows copying only over HTTPS.");
  return (
    <section aria-label="Selected line" className="rounded-panel border border-edge p-3">
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="mr-auto font-semibold">
          {line.number ? `Line ${line.number.toLocaleString("en")}` : "Selected line"}, step {step}
          {line.kind === "stderr" ? ", standard error" : null}
        </h2>
        <Button onClick={() => copy("Link", new URL(href, location.href).href)}>Copy link</Button>
        <Button onClick={() => copy("Line", visibleText(line))}>Copy text</Button>
        <Button onClick={onClose}>Close</Button>
      </div>
      <pre tabIndex={0} role="region" aria-label="Whole line" className="mt-2 max-h-32 overflow-auto font-mono text-[0.75rem] leading-[1.125rem] break-all whitespace-pre-wrap">
        {visibleText(line) || " "}
      </pre>
    </section>
  );
}
