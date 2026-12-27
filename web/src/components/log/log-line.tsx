import { type CSSProperties, memo } from "react";
import { SHOWN } from "@/features/logs/document";
import { plain, settled, spans } from "@/features/logs/ansi";
import type { Line } from "@/features/logs/window";
import { cn } from "@/lib/utils";

export interface LogLineProps {
  line: Line;
  /** Its text grows in place: without this nothing would say that it did. */
  chars: number;
  href: string;
  wrap: boolean;
  whole: boolean;
  selected: boolean;
  /** The error that the failure is about. */
  marked: boolean;
  /** When it was stored, where that is another second than the line before. Null: no such column. */
  time: string | null;
  /** Has to be measured once it is drawn. */
  unsure: boolean;
  onWhole: (line: Line) => void;
}

const NUMBER = "log-number sticky left-0 z-1 w-(--number) shrink-0 pr-3 text-right select-none";

/** One line: text nodes and colours, nothing else. What a job wrote is never markup. */
export const LogLine = memo(function LogLine({ line, href, wrap, whole, selected, marked, time, unsure, onWhole }: LogLineProps) {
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
  const parts: { text: string; look: string }[] = [];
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
      <a href={href} tabIndex={-1} title={line.kind === "stderr" ? "Standard error" : undefined} className={cn(NUMBER, ground, selected ? "text-live" : marked ? "text-fail" : "text-faint", "hover:text-foreground", marked ? "shadow-[inset_2px_0_0_var(--fail)]" : line.kind === "stderr" ? "shadow-[inset_-2px_0_0_var(--line-strong)]" : "")}>
        {line.number}
      </a>
      {time === null ? null : <span className="log-time w-(--time) shrink-0 text-faint select-none">{time}</span>}
      <span className={cn("log-text pr-4", line.kind === "stderr" ? "pl-2" : "pl-2", wrap ? "min-w-0 flex-1 break-all whitespace-break-spaces" : "whitespace-pre")} style={TABS}>
        {parts.map(({ text, look }, i) => (look ? <span key={i} className={look}>{text}</span> : text))}
        {more > 0 ? (
          <button type="button" data-extra onClick={() => onWhole(line)} className="ml-2 font-sans text-foreground underline decoration-line-strong underline-offset-2 select-none">
            {more.toLocaleString("en")} more characters
          </button>
        ) : null}
      </span>
    </div>
  );
});

const TABS: CSSProperties = { tabSize: 8 };
