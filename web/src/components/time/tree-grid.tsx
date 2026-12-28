"use client";
import { createContext, type CSSProperties, type KeyboardEvent, type MouseEvent, type ReactNode, use, useRef, useState } from "react";

/* Not UI SDK's Waterfall, whose core alone is a tenth of what the page may load. */

const Current = createContext<string | null>(null);

export interface TreeRow {
  value: string;
  level: number;
  /** Undefined for a row that holds no others. */
  open?: boolean;
  /** Its place among its siblings, from 1, and how many they are. */
  place: number;
  of: number;
}

/**
 * Rows that open and close, with one tab stop: the arrow keys go up and down, right opens or enters, left closes or
 * leaves, Home and End go to the ends. A click anywhere but on a control toggles a row; Enter does what `onEnter` does.
 */
export function TreeGrid({ label, rows, onToggle, onEnter, className, style, children }: { label: string; rows: TreeRow[]; onToggle: (value: string) => void; onEnter: (value: string) => void; className?: string; style?: CSSProperties; children: ReactNode }) {
  const [current, setCurrent] = useState<string | null>(null);
  const grid = useRef<HTMLDivElement>(null);
  const stop = rows.some(({ value }) => value === current) ? current : (rows[0]?.value ?? null);

  function press(event: KeyboardEvent) {
    // A control inside a row has its own keys.
    const { target } = event;
    if (!(target instanceof HTMLElement) || target.role !== "row" || event.ctrlKey || event.metaKey || event.altKey) return;
    const at = rows.findIndex(({ value }) => value === target.dataset.value);
    const row = rows[at];
    if (!row) return;
    let to = at;
    if (event.key === "ArrowDown") to = Math.min(rows.length - 1, at + 1);
    else if (event.key === "ArrowUp") to = Math.max(0, at - 1);
    else if (event.key === "Home") to = 0;
    else if (event.key === "End") to = rows.length - 1;
    else if (event.key === "ArrowRight") {
      if (row.open === false) onToggle(row.value);
      else if (row.open) to = at + 1;
    } else if (event.key === "ArrowLeft") {
      if (row.open) onToggle(row.value);
      else to = Math.max(0, rows.findLastIndex(({ level }, i) => i < at && level < row.level));
      if (!row.open && row.level === 1) to = at;
    } else if (event.key === "Enter") onEnter(row.value);
    else if (event.key === " ") onToggle(row.value);
    else return;
    event.preventDefault();
    if (to !== at) [...grid.current!.querySelectorAll<HTMLElement>("[data-value]")][to]?.focus();
  }

  function click(event: MouseEvent) {
    const target = event.target as HTMLElement;
    if (target.closest("a, button")) return;
    const row = target.closest<HTMLElement>("[data-value]");
    // Marking text in a row is not a click on it.
    if (row && !getSelection()?.toString()) onToggle(row.dataset.value!);
  }

  return (
    <div
      ref={grid}
      role="treegrid"
      aria-label={label}
      onKeyDown={press}
      onClick={click}
      onFocus={(event) => {
        const row = event.target.closest<HTMLElement>("[data-value]");
        if (row) setCurrent(row.dataset.value!);
      }}
      className={className}
      style={style}
    >
      <Current value={stop}>{children}</Current>
    </div>
  );
}

export function TreeGridRow({ row: { value, level, open, place, of }, className, children }: { row: TreeRow; className?: string; children: ReactNode }) {
  return (
    <div role="row" data-value={value} data-open={open || undefined} tabIndex={useStop(value)} aria-level={level} aria-posinset={place} aria-setsize={of} aria-expanded={open} className={className}>
      {children}
    </div>
  );
}

/** For a control inside a row: only that of the row that has the tab stop is one too. */
export const useStop = (value: string) => (use(Current) === value ? 0 : -1);
