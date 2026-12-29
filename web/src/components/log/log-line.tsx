import { type CSSProperties, Fragment, memo, type ReactNode } from "react";
import { ChevronRightIcon } from "@/components/ui/icons";
import { SHOWN } from "@/features/logs/document";
import { plain, settled, spans } from "@/features/logs/ansi";
import { SERVICE_LOG } from "@/features/logs/services";
import { GROUP, type Line } from "@/features/logs/window";
import { mayBreak, rowEnds } from "@/features/logs/wrap";
import { cn } from "@/lib/utils";

export interface LogLineProps {
  line: Line;
  /** Its text grows in place: without this nothing would say that it did. */
  chars: number;
  wrap: boolean;
  /** Characters in a row of wrapped lines. Infinite until the page knows its own width. */
  columns: number;
  whole: boolean;
  selected: boolean;
  /** The error that the failure is about. */
  marked: boolean;
  /** When it was stored, where that is another second than the line before. Null: no such column. */
  time: string | null;
  /** Has to be measured once it is drawn. */
  unsure: boolean;
  /** It is the head of a group of lines. */
  group: "folded" | "open" | null;
  onWhole: (line: Line) => void;
  onGroup: (line: Line) => void;
}

const NUMBER = "log-number sticky left-0 z-1 w-(--number) shrink-0 pr-3 text-right select-none";

/** One line: text nodes and colours, nothing else. What a job wrote is never markup. */
export const LogLine = memo(function LogLine({ line, wrap, columns, whole, selected, marked, time, unsure, group, onWhole, onGroup }: LogLineProps) {
  if (line.kind === "gap") {
    return (
      <div className="log-row flex min-h-5 bg-warn-tint">
        <span className={cn(NUMBER, "bg-warn-tint")} />
        {time === null ? null : <span className="w-(--time) shrink-0" />}
        <span className="log-text sticky left-(--number) font-sans text-warn">{line.text}</span>
      </div>
    );
  }
  const raw = settled(line.text);
  const parts: Part[] = [];
  let room = whole ? Number.POSITIVE_INFINITY : SHOWN;
  for (const { text, look } of spans(raw)) {
    if (room <= 0) break;
    parts.push({ text: text.slice(0, room), look });
    room -= text.length;
  }
  const more = !whole && raw.length > SHOWN ? plain(raw).length - SHOWN : 0;
  const ground = selected ? "bg-live-tint" : marked ? "bg-fail-tint" : "bg-well";
  return (
    <div data-spot={`${line.seq}.${line.row}`} data-unsure={unsure || undefined} aria-current={selected || undefined} className={cn("log-row flex min-h-5 [contain:layout_style]", ground, marked ? "shadow-[inset_2px_0_0_var(--fail)]" : "")}>
      {/* No link: a list of the links on the page would be nothing but these. A chosen line has one to copy. */}
      <span aria-hidden="true" title={line.kind === "stderr" ? "Standard error" : undefined} className={cn(NUMBER, ground, selected ? "text-live" : marked ? "text-fail" : "text-faint", "cursor-pointer hover:text-foreground", marked ? "shadow-[inset_2px_0_0_var(--fail)]" : line.kind === "stderr" ? "shadow-[inset_-2px_0_0_var(--line-strong)]" : "")}>
        {line.number}
      </span>
      {time === null ? null : <span className="log-time w-(--time) shrink-0 text-faint select-none">{time}</span>}
      {group ? (
        <button type="button" aria-expanded={group === "open"} onClick={() => onGroup(line)} className="flex h-5 min-w-0 items-center gap-1 pr-4 pl-2 text-left text-foreground -outline-offset-2! hover:underline">
          <ChevronRightIcon className={cn("size-3.5 shrink-0 text-faint", group === "open" ? "rotate-90" : "")} />
          <span className={cn("log-text", wrap ? "truncate" : "whitespace-pre")}>{plain(raw).slice(GROUP.length) || "Group"}</span>
        </button>
      ) : (
      <span className={cn("log-text pr-4", line.kind === "stderr" && raw.startsWith(SERVICE_LOG) ? "font-medium text-foreground" : "", line.kind === "stderr" ? "pl-2" : "pl-2", wrap ? "min-w-0 flex-1 whitespace-pre-wrap [overflow-wrap:anywhere]" : "whitespace-pre")} style={TABS}>
        {wrap ? wrapped(parts, columns) : inks(parts)}
        {more > 0 ? (
          <button type="button" data-extra onClick={() => onWhole(line)} className="ml-2 font-sans text-foreground underline decoration-line-strong underline-offset-2 select-none">
            {more.toLocaleString("en")} more characters
          </button>
        ) : null}
      </span>
      )}
    </div>
  );
});

interface Part {
  text: string;
  look: string;
}

const inks = (parts: Part[]): ReactNode => parts.map(({ text, look }, i) => (look ? <span key={i} className={look}>{text}</span> : text));

/** The parts of a line in rows of `columns`. What the browser breaks itself is told where it may. */
function wrapped(parts: Part[], columns: number): ReactNode {
  const text = parts.map((part) => part.text).join("");
  const known = columns !== Number.POSITIVE_INFINITY;
  const simple = !/[^\x20-\x7e]/.test(text);
  if (text.length > SHOWN || (simple && text.length <= columns && known)) return inks(parts);
  const ends = known ? rowEnds(text, columns) : placesOf(text);
  if (ends.length === 1) return inks(parts);
  // A row of plain text has the width it was given; of other text only the browser knows how wide it is.
  const firm = known && simple;
  const rows: ReactNode[] = [];
  let part = 0;
  let within = 0;
  let from = 0;
  for (const end of ends) {
    const row: Part[] = [];
    while (from < end) {
      const { text: all, look } = parts[part]!;
      const piece = all.slice(within, within + end - from);
      row.push({ text: piece, look });
      from += piece.length;
      within += piece.length;
      if (within === all.length) {
        part++;
        within = 0;
      }
    }
    rows.push(
      <Fragment key={from}>
        {firm ? <span className="whitespace-pre">{inks(row)}</span> : inks(row)}
        {end < text.length ? <wbr /> : null}
      </Fragment>,
    );
  }
  return rows;
}

/** Where a row may end and a browser would not see it by itself. */
function placesOf(text: string): number[] {
  const places: number[] = [];
  for (let i = 1; i < text.length; i++) if (text[i - 1] !== " " && mayBreak(text, i)) places.push(i);
  return [...places, text.length];
}

const TABS: CSSProperties = { tabSize: 8 };
