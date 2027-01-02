"use client";
import { type ClipboardEvent, type CSSProperties, type KeyboardEvent, type MouseEvent, type ReactNode, type Ref, useCallback, useEffect, useLayoutEffect, useRef, useSyncExternalStore } from "react";
import { CopyButton } from "@/components/run/copy-button";
import type { LogTimes } from "@/components/shell/cookies";
import { StateGlyph } from "@/components/state";
import { ChevronRightIcon } from "@/components/ui/icons";
import { FOLDED, HEAD, HIDDEN, LEAD, type LogStep, ROW, type Section, SPARE } from "@/features/logs/document";
import { linesOf, storedAt } from "@/features/logs/outline";
import { compare, FOOT, isOutput, type LogStore, type Spot } from "@/features/logs/store";
import type { Line } from "@/features/logs/window";
import { clock, count, exactly } from "@/lib/format";
import { lookOf, stateLabel, TONE } from "@/lib/states";
import { cn } from "@/lib/utils";
import { useZone } from "@/lib/zone";
import { LogLine } from "./log-line";

export interface LogViewProps {
  store: LogStore;
  label: string;
  steps: LogStep[];
  /** The address of a step, by its id. */
  stepAddress: (step: string) => string;
  /** The step that runs. */
  running: number | null;
  /** The line of the whole log that the failure is about. */
  error: number | null;
  wrap: boolean;
  times: LogTimes;
  /** What times are counted from. */
  since: number | null;
  needle: string;
  foot: ReactNode;
  /** The line it opens at. */
  opens: Spot | null;
  nonce: string | undefined;
  ref?: Ref<HTMLDivElement>;
}

/**
 * Puts the port of a page that comes from the server where the store will put it, before anything is painted. Otherwise
 * other lines are seen until the page listens. Again when the font comes, in which the lines above have another height,
 * until somebody has scrolled or the page listens.
 */
const OPENS = `(s=>{const p=s.previousElementSibling,l=p.querySelector('[data-spot="'+s.dataset.at+'"]'),go=()=>{p.scrollTop=l?p.scrollTop+l.getBoundingClientRect().top-p.getBoundingClientRect().top-(${LEAD}):p.scrollHeight;s.at=p.scrollTop};go();new ResizeObserver((_,o)=>{p.scrollTop===s.at?go():o.disconnect()}).observe(p.lastElementChild)})(document.currentScript)`;
const never = () => () => {};

const useLayout = typeof window === "undefined" ? useEffect : useLayoutEffect;
/** Space beside the text of a line. */
const PADDING = 24;

/** The lines. Only those near the screen exist, in the order they are read in, so that marking text works as anywhere. */
export function LogView({ opens, nonce, store, label, steps, stepAddress, running, error, wrap, times, since, needle, foot, ref }: LogViewProps) {
  const port = useRef<HTMLDivElement | null>(null);
  const probe = useRef<HTMLSpanElement>(null);
  const opener = useRef<HTMLScriptElement & { /** Where it put the port, until the page listens. */ at?: number }>(null);
  const version = useSyncExternalStore(store.subscribe, store.version, store.version);
  const served = useSyncExternalStore(never, () => false, () => true);
  const zone = useZone();
  const { doc } = store;
  const parts = store.visible();
  const { selection } = store;
  const [from, to] = !selection ? [null, null] : compare(selection.from, selection.to) <= 0 ? [selection.from, selection.to] : [selection.to, selection.from];
  const digits = Math.max(4, String(Math.max(store.points.at(-1)?.[1] ?? 0, doc.sections.at(-1)?.window?.lines.at(-1)?.number ?? 0)).length);
  const onWhole = useCallback((line: Line) => store.whole(line), [store]);
  const onGroup = useCallback((line: Line) => store.toggleGroup(line), [store]);

  // Before the browser paints: the height of what is there now and the place in it belong together.
  // biome-ignore lint/correctness/useExhaustiveDependencies: after every drawing of the store
  useLayout(() => {
    const at = port.current!;
    // A page from the server stands where it has to; its rows are still counted without knowing the width.
    if (served) return;
    if (store.goal !== null) {
      at.scrollTop = store.goal;
      store.goal = null;
    }
    const sizes: [Line, number][] = [];
    for (const row of at.querySelectorAll<HTMLElement>("[data-unsure]")) {
      const [seq, line] = row.dataset.spot!.split(".").map(Number);
      const found = store.lineAt({ seq: seq!, row: line! });
      if (found) sizes.push([found, Math.max(1, Math.round(row.offsetHeight / ROW))]);
    }
    store.measured(sizes);
  }, [store, version, served]);

  // Before the first of the drawings below, which would scroll back.
  // biome-ignore lint/correctness/useExhaustiveDependencies: only of the page as it came
  useLayout(() => {
    if (!served) return;
    const { scrollTop, clientHeight, scrollHeight } = port.current!;
    if (Math.abs(scrollTop - (opener.current?.at ?? 0)) > 1) store.moved(scrollTop, scrollTop + clientHeight >= scrollHeight - 1);
    if (opener.current) opener.current.at = undefined;
  }, [store]);

  useLayout(() => {
    const at = port.current!;
    const fit = () => {
      const text = at.querySelector<HTMLElement>("[data-text]")!;
      const width = probe.current!.getBoundingClientRect().width / 100;
      store.sized(at.clientHeight, wrap ? Math.max(10, Math.floor((at.clientWidth - text.offsetLeft - PADDING) / width + 0.001)) : Number.POSITIVE_INFINITY);
    };
    store.placed = () => at.scrollTop;
    fit();
    const watch = new ResizeObserver(fit);
    watch.observe(at);
    // Its width is the font's.
    watch.observe(probe.current!);
    return () => {
      store.placed = null;
      watch.disconnect();
    };
  }, [store, wrap, times, digits]);

  useEffect(() => {
    const at = port.current!;
    const mark = () => {
      const chosen = getSelection();
      store.marking = Boolean(chosen && !chosen.isCollapsed && chosen.anchorNode && at.contains(chosen.anchorNode));
    };
    document.addEventListener("selectionchange", mark);
    return () => document.removeEventListener("selectionchange", mark);
  }, [store]);

  useHits(port, needle, store.current, version);

  function key(event: KeyboardEvent) {
    if (event.metaKey || event.ctrlKey || event.altKey) return;
    const own = event.target === event.currentTarget;
    if (event.key === "Home") store.toStart();
    else if (event.key === "End") void store.toEnd();
    else if (own && event.key === "Enter" && !store.selection) store.step(1, false);
    else if (own && event.key === "ArrowDown" && store.selection) store.step(1, event.shiftKey);
    else if (own && event.key === "ArrowUp" && store.selection) store.step(-1, event.shiftKey);
    else if (event.key === "Escape" && store.selection) store.select(null);
    else return;
    event.preventDefault();
  }

  function press(event: MouseEvent) {
    if (event.button || event.metaKey || event.ctrlKey || event.altKey) return;
    const number = (event.target as Element).closest<HTMLElement>(".log-number");
    if (!number) return;
    event.preventDefault();
    const [seq, row] = number.parentElement!.dataset.spot!.split(".").map(Number);
    const line = store.lineAt({ seq: seq!, row: row! });
    if (line) store.select(line, event.shiftKey);
    port.current!.focus({ preventScroll: true });
  }

  // `font-size-adjust`: until the font has come another one stands in, and lines must not wrap elsewhere by then.
  return (
    <>
    {/* biome-ignore lint/a11y/useKeyWithClickEvents: the arrow keys select */}
    <div
      ref={(node) => {
        port.current = node;
        if (typeof ref === "function") ref(node);
        else if (ref) ref.current = node;
      }}
      // biome-ignore lint/a11y/noNoninteractiveTabindex: it scrolls
      tabIndex={0}
      role="region"
      aria-label={label}
      aria-describedby="log-keys"
      onScroll={({ currentTarget: at }) => store.scrolled(at.scrollTop, at.scrollTop + at.clientHeight >= at.scrollHeight - 1)}
      onKeyDown={key}
      onClick={press}
      onMouseDown={(event) => event.shiftKey && (event.target as Element).closest(".log-number") && event.preventDefault()}
      onCopy={copyMarked}
      style={{ "--number": `calc(${digits}ch + 1.25rem)`, "--time": times === "clock" ? "10ch" : "7ch" } as CSSProperties}
      className="log-port @container relative min-h-0 min-w-0 flex-1 overflow-auto overscroll-contain bg-well font-mono text-xs leading-5 text-log [font-size-adjust:ch-width_0.6] [overflow-anchor:none]"
    >
      <div aria-hidden="true" className="flex h-0 overflow-hidden">
        <span className="w-(--number) shrink-0" />
        {times ? <span className="w-(--time) shrink-0" /> : null}
        <span data-text ref={probe} className="shrink-0">
          {"0".repeat(100)}
        </span>
      </div>
      <div className={wrap ? "w-full" : "w-max min-w-full"}>
        {parts.map(({ section, from: first, to: last }) => (
          <div key={section.step} style={served ? { minHeight: section.height } : { height: section.height }}>
            <Head section={section} step={steps.find(({ index }) => index === section.step)} running={section.step === running} store={store} address={stepAddress} />
            {section.open ? (
              <div className="log-lines" style={{ paddingTop: doc.topOf(section, first) - section.top - HEAD }}>
                {rows(section, first, last)}
                {(section.ended || section.tail) && section.window?.lines.length ? null : last >= (section.window?.lines.length ?? 0) ? <Between section={section} store={store} /> : null}
              </div>
            ) : null}
          </div>
        ))}
        <div role="status" style={{ height: FOOT }} className="sticky left-0 flex w-[100cqw] items-start gap-2 px-(--gutter) pt-3 font-sans text-xs text-muted-foreground">
          {foot}
        </div>
        {opens ? <div aria-hidden="true" style={{ height: `${SPARE * 100}dvh` }} className="md:hidden" /> : null}
      </div>
    </div>
    {served && (opens || store.following) ? <script ref={opener} nonce={nonce} data-at={opens ? `${opens.seq}.${opens.row}` : ""} suppressHydrationWarning dangerouslySetInnerHTML={{ __html: OPENS }} /> : null}
    </>
  );

  function rows(section: Section, first: number, last: number) {
    let before = "";
    return section.window?.lines.slice(first, last).map((line, i) => {
      const mark = section.marks?.[first + i];
      if (mark === HIDDEN) return null;
      let time: string | null = null;
      if (times) {
        const at = isOutput(line) ? storedAt(store.points, line.seq) : null;
        const said = at === null || since === null ? "" : times === "clock" ? exactly(at, zone).slice(-8) : clock(Math.max(0, Math.floor((at - since) / 1000)) * 1000);
        time = said === before ? "" : said;
        before = said || before;
      }
      const chosen = from !== null && isOutput(line) && compare(line, from) >= 0 && compare(line, to) <= 0;
      return <LogLine key={`${line.seq}.${line.row}`} line={line} chars={line.text.length} wrap={wrap} columns={doc.columns} whole={doc.isWhole(line)} selected={chosen} marked={error !== null && line.number === error} time={time} unsure={!mark && !doc.isSure(line)} group={mark ? (mark === FOLDED ? "folded" : "open") : null} onWhole={onWhole} onGroup={onGroup} />;
    });
  }
}

/** Stays at the top while its lines pass under it. */
function Head({ section, step, running, store, address }: { section: Section; step: LogStep | undefined; running: boolean; store: LogStore; address: (step: string) => string }) {
  const wrote = linesOf(store.points, section.step);
  const held = section.begun && (section.ended || section.tail) && section.window ? section.window.lines.filter(isOutput) : null;
  const lines = held ? (held.length ? held.at(-1)!.number - held[0]!.number + 1 : 0) : null;
  const state = step?.outcome ?? (running ? "running" : store.complete ? null : wrote ? "passed" : "blocked");
  // The outline passes over a step that wrote little: without a point it is not known to have written nothing.
  const never = step?.outcome === "not_run" || step?.outcome === "skipped" || (!store.complete && !step?.outcome && !wrote && !section.window);
  const said = lines !== null ? (lines ? count(lines, "line") : "No output") : wrote ? (wrote.exact ? count(wrote.lines, "line") : `about ${rounded(wrote.lines)} lines`) : step?.outcome && never ? "Not run" : "";
  const nothing = never && !section.open;
  // Whether it passed is known only when the attempt has reported.
  const known = step?.outcome !== undefined || running;
  return (
    <div style={{ height: HEAD }} className="log-head group sticky top-0 left-0 z-10 w-[100cqw] border-b bg-background font-sans">
    <button type="button" aria-expanded={section.open} disabled={nothing} onClick={() => store.toggle(section.step)} className="flex size-full items-center gap-2 px-(--gutter) text-left text-xs -outline-offset-2! transition-colors enabled:hover:bg-muted">
      <ChevronRightIcon className={cn("-ml-1 size-3.5 shrink-0 text-faint", section.open ? "rotate-90" : "", nothing ? "invisible" : "")} />
      <span className="flex w-3 shrink-0 justify-center">{known && state ? <StateGlyph state={state} size={12} label={stateLabel(state, step?.allowed)} /> : <span className="size-1 rounded-full bg-trace" />}</span>
      <span className={cn("min-w-0 truncate font-medium", state && ["failed", "timed-out"].includes(lookOf(state)) ? TONE[lookOf(state)] : nothing ? "text-muted-foreground" : "text-foreground")}>{step?.id ?? `Step ${section.step + 1}`}</span>
      {step?.outcome && !["passed", "failed", "not_run", "skipped"].includes(step.outcome) ? <span className="shrink-0 text-muted-foreground">{stateLabel(step.outcome, step.allowed)}</span> : null}
      {step?.exit_code ? <span className="shrink-0 text-muted-foreground max-sm:hidden">exit code {step.exit_code}</span> : null}
      <span className="ml-auto shrink-0 text-faint">{said}</span>
      <span className="w-12 shrink-0 text-right text-muted-foreground">{step?.duration_ns === undefined ? "" : clock(step.duration_ns / 1e6)}</span>
    </button>
    {step && !nothing ? (
      <CopyButton variant="ghost" size="sm" text={async () => location.origin + address(step.id)} className="absolute top-1 right-[calc(var(--gutter)+11rem)] h-7! bg-muted text-xs opacity-0 group-hover:opacity-100 focus-visible:opacity-100 max-md:hidden">
        Copy link<span className="sr-only"> to the step {step.id}</span>
      </CopyButton>
    ) : null}
    </div>
  );
}

const rounded = (lines: number) => {
  const unit = 10 ** Math.max(0, String(lines).length - 2);
  return (Math.round(lines / unit) * unit).toLocaleString("en");
};

/** The last row of a step whose lines are not all here. */
function Between({ section, store }: { section: Section; store: LogStore }) {
  if (section.failed !== null) {
    return (
      <p className="sticky left-0 flex h-5 w-[100cqw] gap-2 px-(--gutter) font-sans text-warn">
        <span className="truncate">Could not read more. {section.failed}</span>
        <button type="button" className="shrink-0 text-foreground underline underline-offset-2" onClick={() => store.retry(section.step)}>
          Try again
        </button>
      </p>
    );
  }
  return <p className="sticky left-0 h-5 w-[100cqw] px-(--gutter) font-sans text-faint">{section.ended ? "This step wrote nothing." : section.tail ? "" : "Reading"}</p>;
}

/** Marked text without the numbers beside it, one line of the log on each line. */
function copyMarked(event: ClipboardEvent) {
  const chosen = getSelection();
  if (!chosen || chosen.isCollapsed) return;
  const part = chosen.getRangeAt(0).cloneContents();
  for (const extra of part.querySelectorAll("[data-extra], .log-head, .log-number, .log-time")) extra.remove();
  const lines = part.querySelectorAll(".log-text");
  if (!lines.length) return;
  event.preventDefault();
  event.clipboardData.setData("text/plain", [...lines].map((line) => line.textContent).join("\n"));
}

/** Marks a text wherever it is drawn. The browser paints it over the lines, and no line has to be built again. */
function useHits(port: { current: HTMLElement | null }, needle: string, current: Spot | null, version: number) {
  // biome-ignore lint/correctness/useExhaustiveDependencies: after every drawing of the store
  useEffect(() => {
    if (typeof Highlight === "undefined") return;
    CSS.highlights.delete("log-hit");
    CSS.highlights.delete("log-current");
    if (!needle || !port.current) return;
    const hits = new Highlight();
    const now = new Highlight();
    now.priority = 1;
    for (const line of port.current.querySelectorAll<HTMLElement>("[data-spot] .log-text")) {
      const text = line.textContent!;
      let at = text.indexOf(needle);
      if (at < 0) continue;
      const nodes: Text[] = [];
      for (const walker = document.createTreeWalker(line, NodeFilter.SHOW_TEXT); walker.nextNode(); ) nodes.push(walker.currentNode as Text);
      const place = (offset: number): [Text, number] => {
        let left = offset;
        for (const node of nodes) {
          if (left <= node.length) return [node, left];
          left -= node.length;
        }
        return [nodes.at(-1)!, nodes.at(-1)!.length];
      };
      const mine = current !== null && line.parentElement!.dataset.spot === `${current.seq}.${current.row}`;
      for (; at >= 0; at = text.indexOf(needle, at + needle.length)) {
        const range = new Range();
        range.setStart(...place(at));
        range.setEnd(...place(at + needle.length));
        (mine ? now : hits).add(range);
      }
    }
    CSS.highlights.set("log-hit", hits);
    CSS.highlights.set("log-current", now);
  }, [port, needle, current, version]);
  useEffect(
    () => () => {
      if (typeof Highlight === "undefined") return;
      CSS.highlights.delete("log-hit");
      CSS.highlights.delete("log-current");
    },
    [],
  );
}
