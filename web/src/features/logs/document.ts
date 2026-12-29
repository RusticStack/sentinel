/**
 * A log as it is laid out: every step under a head of its own, open or folded. Heights are worked out from the text and
 * not measured, so a place in a log of any length is found without drawing it.
 */
import { plain, settled } from "./ansi.ts";
import { rowEnds, widthAt } from "./wrap.ts";
import { GROUP, GROUP_END, type Line, type LogWindow } from "./window.ts";

export const ROW = 20;
export const HEAD = 36;
/** What is above a line that the log goes to: on a phone, where most of the screen says why, only the line before it. */
export const LEAD = `innerWidth<768?${HEAD + ROW}:Math.max(${HEAD + ROW},p.clientHeight/3)`;
/** On a phone the part of the screen left empty below the log: an error in its last lines can still come to the top, where the page shows it. */
export const SPARE = 0.7;
export const leadOf = (viewport: number, phone: boolean) => (phone ? HEAD + ROW : Math.max(HEAD + ROW, viewport / 3));
/** A longer line is cut there until somebody asks for the rest. */
export const SHOWN = 2000;

export interface LogStep {
  index: number;
  id: string;
  /** Known once the attempt has settled. */
  outcome?: string;
  /** Of a failure that is allowed: how the step ended. */
  allowed?: string;
  exit_code?: number;
  duration_ns?: number;
}

export class Section {
  readonly step: number;
  open = false;
  /** Somebody opened or folded it: it is no longer opened by itself. */
  touched = false;
  window: LogWindow | null = null;
  /** The last frame that was read for it, whether it was the step's or not. */
  at = 0;
  /** The window holds the first and the last line that the step wrote. */
  begun = false;
  ended = false;
  /** All that is stored is held, and the step goes on: the stream brings the rest. */
  tail = false;
  failed: string | null = null;
  /** What was read for an earlier window is recognised by this and dropped. */
  turn = 0;
  top = 0;
  height = HEAD;
  /** Rows before each line; null while every line has one. */
  rows: Uint32Array | null = null;
  /** What each line is to a group of lines; null while there is no group. */
  marks: Uint8Array | null = null;

  constructor(step: number) {
    this.step = step;
  }

  /** A row that says that earlier lines are being read. */
  get lead() {
    return this.window && !this.begun ? 1 : 0;
  }

  reset(window: LogWindow | null) {
    this.window = window;
    this.turn++;
    this.begun = this.ended = this.tail = false;
    this.failed = null;
    this.at = window?.to ?? 0;
  }
}

/** Of a line: not drawn, or the head of a group that is folded or open. */
export const HIDDEN = 1;
export const FOLDED = 2;
export const UNFOLDED = 3;

/** A group and the lines in it, by their index. It has no end while that is not read. */
interface Group {
  head: number;
  end: number | null;
}

/** There are none within others: the next one ends the one before, as on GitHub. */
function groupsOf(lines: Line[]): Group[] {
  const groups: Group[] = [];
  for (let i = 0; i < lines.length; i++) {
    const { text } = lines[i]!;
    const begins = text.startsWith(GROUP);
    if (!begins && !text.startsWith(GROUP_END)) continue;
    const last = groups.at(-1);
    if (last && last.end === null) last.end = begins ? i - 1 : i;
    if (begins) groups.push({ head: i, end: null });
  }
  return groups;
}

const isAfter = (a: { seq: number; row: number }, b: { seq: number; row: number }) => a.seq > b.seq || (a.seq === b.seq && a.row > b.row);

/** A place that stays where it is on the screen while lines come and go above it. */
export interface Anchor {
  step: number;
  /** Null: the step's head. */
  line: { seq: number; row: number } | null;
  /** How far below the top of it the screen begins. */
  by: number;
}

/** What the text of a cut line has after it, in columns. */
const MORE = 28;

/** The columns of a line in a font of one width. Null for what has to be measured. */
export function columns(text: string): { columns: number; sure: boolean } {
  // biome-ignore lint/suspicious/noControlCharactersInRegex: everything but plain ASCII
  if (!/[^\x20-\x7e]/.test(text)) return { columns: text.length, sure: true };
  let columns = 0;
  for (let i = 0; i < text.length; i++) columns += widthAt(text, i, columns);
  return { columns, sure: false };
}

interface Size {
  chars: number;
  whole: boolean;
  columns: number;
  sure: boolean;
  cut: boolean;
  /** The rows at a width, and whether they were measured there. */
  rows: { at: number; count: number; measured: boolean } | null;
}

export class LogDocument {
  sections: Section[] = [];
  height = 0;
  /** Characters in a row; infinite while lines are not wrapped. */
  columns = Number.POSITIVE_INFINITY;
  #sizes = new WeakMap<Line, Size>();
  /** Long lines that somebody opened. */
  #whole = new WeakSet<Line>();
  /** By its first line, whether a group is open. One that is not here is, until its end has been read. */
  #groups = new WeakMap<Line, boolean>();

  of(step: number): Section {
    const at = this.sections.findIndex((section) => section.step >= step);
    if (this.sections[at]?.step === step) return this.sections[at]!;
    const section = new Section(step);
    this.sections.splice(at < 0 ? this.sections.length : at, 0, section);
    return section;
  }

  isWhole = (line: Line) => this.#whole.has(line);
  makeWhole(line: Line) {
    this.#whole.add(line);
  }

  /** Folds the groups whose end has been read since, but not over the line that somebody looks at. */
  settle(at: { step: number; line: { seq: number; row: number } | null } | null) {
    for (const { step, window } of this.sections) {
      if (!window?.grouped) continue;
      for (const { head, end } of groupsOf(window.lines)) {
        const first = window.lines[head]!;
        if (end === null || this.#groups.has(first)) continue;
        const line = at?.step === step ? at.line : null;
        this.#groups.set(first, line !== null && isAfter(line, first) && !isAfter(line, window.lines[end]!));
      }
    }
  }

  toggleGroup(line: Line) {
    this.#groups.set(line, this.#groups.get(line) === false);
  }

  /** Opens the group that hides a line. Says whether there was one: then everything has another place. */
  reveal(section: Section, index: number): boolean {
    if (section.marks?.[index] !== HIDDEN) return false;
    const { lines } = section.window!;
    const group = groupsOf(lines).findLast(({ head }) => head < index);
    if (!group || (group.end !== null && group.end < index)) return false;
    this.#groups.set(lines[group.head]!, true);
    this.layout();
    return true;
  }

  #marksOf(lines: Line[]): Uint8Array {
    const marks = new Uint8Array(lines.length);
    lines.forEach(({ text }, i) => text.startsWith(GROUP_END) && (marks[i] = HIDDEN));
    for (const { head, end } of groupsOf(lines)) {
      const open = this.#groups.get(lines[head]!) !== false;
      marks[head] = open ? UNFOLDED : FOLDED;
      if (!open) marks.fill(HIDDEN, head + 1, (end ?? lines.length - 1) + 1);
    }
    return marks;
  }

  #size(line: Line): Size {
    const known = this.#sizes.get(line);
    const whole = this.#whole.has(line);
    if (known && known.chars === line.text.length && known.whole === whole) return known;
    const text = plain(settled(line.text));
    const cut = text.length > SHOWN && !whole;
    const size: Size = { ...columns(cut ? text.slice(0, SHOWN) : text), chars: line.text.length, whole, cut, rows: null };
    // The browser breaks what is that long, which spares a page thousands of elements.
    if (text.length > SHOWN) size.sure = false;
    this.#sizes.set(line, size);
    return size;
  }

  rowsOf(line: Line): number {
    if (this.columns === Number.POSITIVE_INFINITY) return 1;
    const size = this.#size(line);
    if (size.rows?.at === this.columns) return size.rows.count;
    if (size.columns + (size.cut ? MORE : 0) <= this.columns) return 1;
    let text = plain(settled(line.text));
    if (size.cut) text = text.slice(0, SHOWN) + "0".repeat(MORE);
    size.rows = { at: this.columns, count: rowEnds(text, this.columns).length, measured: false };
    return size.rows.count;
  }

  /** Whether the rows of a line were worked out from text that a font may draw wider. */
  isSure = (line: Line) => {
    if (this.columns === Number.POSITIVE_INFINITY) return true;
    const { sure, rows } = this.#size(line);
    return sure || (rows?.at === this.columns && rows.measured);
  };

  measured(line: Line, rows: number) {
    this.#size(line).rows = { at: this.columns, count: rows, measured: true };
  }

  layout() {
    let top = 0;
    for (const section of this.sections) {
      section.top = top;
      section.rows = section.marks = null;
      let rows = 0;
      if (section.open) {
        const lines = section.window?.lines ?? [];
        rows = lines.length;
        if (section.window?.grouped) section.marks = this.#marksOf(lines);
        if ((section.marks || this.columns !== Number.POSITIVE_INFINITY) && lines.length) {
          section.rows = new Uint32Array(lines.length);
          rows = 0;
          for (let i = 0; i < lines.length; i++) {
            section.rows[i] = rows;
            const mark = section.marks?.[i];
            rows += mark === HIDDEN ? 0 : mark ? 1 : this.rowsOf(lines[i]!);
          }
        }
        // One more says that lines are missing, or that there are none.
        rows += section.lead + ((section.ended || section.tail) && lines.length ? 0 : 1);
      }
      section.height = HEAD + rows * ROW;
      top += section.height;
    }
    this.height = top;
  }

  /** Where a line begins; without an index where the first one does. */
  topOf(section: Section, index = 0): number {
    return section.top + HEAD + (section.lead + (section.rows ? (section.rows[index] ?? 0) : index)) * ROW;
  }

  /** What is at `y`: a line of a step, or -1 for its head and what is above its lines. */
  at(y: number): { section: Section; index: number } | null {
    let section = this.sections[0];
    if (!section) return null;
    for (const each of this.sections) {
      if (each.top > y) break;
      section = each;
    }
    const lines = section.open ? (section.window?.lines.length ?? 0) : 0;
    const row = Math.floor((y - this.topOf(section)) / ROW);
    if (row < 0 || !lines) return { section, index: -1 };
    if (!section.rows) return { section, index: Math.min(row, lines - 1) };
    let low = 0;
    let high = lines - 1;
    while (low < high) {
      const middle = (low + high + 1) >> 1;
      if (section.rows[middle]! <= row) low = middle;
      else high = middle - 1;
    }
    return { section, index: low };
  }

  anchor(y: number, viewport = 0): Anchor | null {
    // Under the head that stays at the top of the screen.
    const found = this.at(y + HEAD);
    if (!found) return null;
    const { section, index } = found;
    const line = section.window?.lines[index];
    if (!line || section.top >= y) {
      // Earlier lines will come between a head and the lines below it. Those are being read, and not the head.
      const waits = this.sections.find((each) => each.open && each.lead && each.window!.lines.length && this.topOf(each) >= y && this.topOf(each) < y + viewport);
      const first = waits?.window!.lines[0];
      if (waits && first) return { step: waits.step, line: { seq: first.seq, row: first.row }, by: y - this.topOf(waits) };
    }
    // A step whose head is still on the screen is held by it.
    if (!line || section.top >= y) return { step: section.step, line: null, by: y - section.top };
    return { step: section.step, line: { seq: line.seq, row: line.row }, by: y - this.topOf(section, index) };
  }

  /** Where the screen has to begin for the anchor to be where it was. */
  place({ step, line, by }: Anchor): number {
    const section = this.of(step);
    if (!line) return section.top + Math.min(by, section.height - HEAD);
    const index = section.open ? (section.window?.find(line.seq, line.row) ?? -1) : -1;
    return index < 0 ? section.top : this.topOf(section, index) + by;
  }
}
