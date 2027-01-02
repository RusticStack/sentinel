/**
 * What the log page shows and what it reads next. One read at a time, and one stream for the end of a log that is still
 * written; both wait until somebody comes near what they would bring.
 */
import type { Link, LogChunk } from "../../api/live.ts";
import type { Fault, Loaded } from "../../api/loaded.ts";
import type { AttemptId, LogFrame, LogGone, LogPage } from "../../api/types.ts";
import type { LogTimes } from "../../components/shell/cookies.ts";
import { plain, settled } from "./ansi.ts";
import { type Anchor, HEAD, HIDDEN, leadOf, LogDocument, type LogStep, ROW, SPARE, type Section } from "./document.ts";
import { addPoint, beforeStep, frameAt, type Points } from "./outline.ts";
import { type Line, LIMITS, LogWindow, type Stretch } from "./window.ts";

/** A line's permanent name: the frame it starts in, and which of that frame's lines it is. */
export interface Spot {
  seq: number;
  row: number;
}

export interface Selection {
  from: Spot;
  to: Spot;
}

/** What the server has read already. */
export interface Given {
  page: LogPage;
  after: number;
  step: number;
}

/** What the reader has chosen before. Without a choice lines are wrapped on a phone. */
export interface LogLook {
  wrap: boolean | null;
  times: LogTimes;
  phone: boolean;
}

export interface StoreOptions {
  attempt: AttemptId;
  steps: LogStep[];
  /** Its job goes on. */
  live: boolean;
  /** Its end is stored. */
  complete: boolean;
  points: Points;
  given: Given | null;
  /** Steps that are open at first. */
  open: number[];
  /** Where it opens: at its end, at a line, or at its beginning. */
  start: "end" | "start" | Spot;
  selection: Selection | null;
  read: (path: string, signal: AbortSignal) => Promise<Loaded<LogPage>>;
  follow: (attempt: AttemptId, after: number, options: { signal: AbortSignal; onLink: (link: Link) => void }) => AsyncGenerator<LogChunk>;
  say: (text: string) => void;
}

/** How far around the screen lines are read, and how far they are drawn. */
const NEAR = 2000 * ROW;
const DRAWN = 30 * ROW;
/** Frames in a read, the most the controller gives. */
const PAGE = 500;
/** Pages of at most 1 MiB. */
const COPIED = 32;
const CONTEXT = 100;
const TAIL = 300;
/** One backward read may cost this much text before it is cut short. */
const BACKWARD_CHARS = 4 << 20;
/** Past the last line of any log: the controller answers with where the log ends. */
const BEYOND = Number.MAX_SAFE_INTEGER;
/** Under the last line: what comes, or that nothing does. */
export const FOOT = 56;
/** So much stays drawn while text is marked with the pointer, because what is not drawn cannot be marked. */
const HELD_ROWS = 600;

/** Lines are drawn at most this often, and by a slow device so seldom that it has nine tenths of its time for the reader. */
const TOGETHER_MS = 250;
const SELDOM_MS = 1000;

interface Feed {
  stop: AbortController;
  /** The last frame that was taken. */
  at: number;
  /** What has come and is not drawn yet. */
  late: LogChunk | null;
  drawn: number;
  /** How long the last drawing kept the page busy. */
  took: number;
  timer: ReturnType<typeof setTimeout> | undefined;
}

export const compare = (a: Spot, b: Spot) => a.seq - b.seq || a.row - b.row;
export const isOutput = (line: Line) => line.row >= 0;
export const textOf = (line: Line) => plain(settled(line.text));

/** The part of a page that one step wrote. */
export function stepOf({ frames, first_line }: Stretch, step: number): Stretch {
  const from = frames.findIndex((frame) => frame.step === step);
  if (from < 0) return { frames: [], first_line: null };
  const before = frames.slice(0, from).reduce((lines, { text }) => lines + text.split("\n").length - 1, 0);
  return { frames: frames.slice(from).filter((frame) => frame.step === step), first_line: first_line === null ? null : first_line + before };
}

export class LogStore {
  readonly doc = new LogDocument();
  points: Points;
  following = false;
  /** Nothing will be added. */
  complete: boolean;
  link: Link = "live";
  /** When the connection was lost. */
  lostAt: number | null = null;
  refused: Fault | null = null;
  gone: LogGone | null = null;
  gaps: [number, number][] = [];
  selection: Selection | null = null;
  /** The line of the search's current match. */
  current: Spot | null = null;
  /** Where the port has to be scrolled to once this state is drawn. */
  goal: number | null = null;
  top = 0;
  /** Where the browser has the port now. It tells of scrolling only a moment after it did it. */
  placed: (() => number) | null = null;
  viewport = 900;
  /** Known with the size of the port. Until then the place is worked out as on the server, which knows no width: the first drawing in the browser has to have the same lines. */
  #phone = false;
  /** Text in the port is marked. */
  marking = false;

  #o: StoreOptions;
  #life = new AbortController();
  #started = false;
  /** The reader scrolled before this ran. */
  #moved = false;
  #busy = false;
  /** A jump that was overtaken by another gives up. */
  #jump = 0;
  #feed: Feed | null = null;
  #wanted: (() => void) | null = null;
  #version = 0;
  #listeners = new Set<() => void>();
  #movers = new Set<() => void>();
  #drawn = { from: 0, to: 0 };

  constructor(options: StoreOptions) {
    this.#o = options;
    this.points = options.points;
    this.complete = options.complete;
    for (const { index } of options.steps) this.doc.of(index);
    for (const point of options.points) this.doc.of(point[4]);
    for (const step of options.open) this.doc.of(step).open = true;
    const { given, start, selection } = options;
    this.selection = selection;
    if (given) this.#adopt([given.page], given.after, given.step);
    if (start === "end" && options.live) this.following = true;
    this.doc.settle(given && typeof start === "object" ? { step: given.step, line: start } : null);
    this.doc.layout();
    if (given) this.goal = this.top = this.#home();
  }

  /** Where the port stands at first. `OPENS` in the view finds the same place before this runs. */
  #home(): number {
    const { start } = this.#o;
    if (this.following) return this.#bottom();
    const found = typeof start === "object" ? this.#find(start) : null;
    return found ? Math.min(this.#bottom() + this.#spare, this.#before(found.section, found.index)) : 0;
  }
  #before = (section: Section, index: number) => Math.max(0, Math.round(this.doc.topOf(section, index) - leadOf(this.viewport, this.#phone)));

  subscribe = (listener: () => void) => {
    this.#listeners.add(listener);
    return () => void this.#listeners.delete(listener);
  };
  version = () => this.#version;
  /** Hears of every scroll as well. */
  onMove = (listener: () => void) => {
    this.#movers.add(listener);
    return () => void this.#movers.delete(listener);
  };
  topNow = () => this.top;

  #emit() {
    this.#version++;
    for (const each of this.#listeners) each();
    for (const each of this.#movers) each();
  }

  /** From here on it reads. Until then it is what the server drew. */
  start() {
    this.#life = new AbortController();
    this.#started = true;
    const { start } = this.#o;
    if (this.#moved) this.change(() => {});
    else if (typeof start === "object") void this.show(start);
    else if (start === "end" && !this.doc.sections.some(({ tail }) => tail)) void this.toEnd();
    else this.change(() => {});
  }

  stop() {
    this.#started = false;
    this.#life.abort();
    this.#drop();
    this.#busy = false;
  }

  /* Places */

  get height() {
    return this.doc.height + FOOT;
  }

  /** Room below the last line, which the view draws where the log opens at a line: see `SPARE`. */
  get #spare() {
    return typeof this.#o.start === "object" && this.#phone ? Math.round(globalThis.innerHeight * SPARE) : 0;
  }
  #bottom = () => Math.max(0, this.height - this.viewport);

  #go(y: number) {
    const to = Math.min(this.#bottom() + (Number.isFinite(y) ? this.#spare : 0), Math.max(0, Math.round(y)));
    if (to === this.top) return;
    this.top = to;
    this.goal = to;
  }

  /** Changes what there is without moving what is on the screen. `to` moves it all the same. */
  change(work: () => void, to?: () => number) {
    // Lines that arrive in that moment must not take the reader back to where they were.
    const now = this.goal === null && !this.following ? this.placed?.() : undefined;
    if (now !== undefined && now < this.top - 1) this.top = now;
    const anchor: Anchor | null = this.doc.anchor(this.top, this.viewport);
    work();
    this.doc.settle(this.following ? null : anchor);
    this.doc.layout();
    if (to) this.#go(to());
    else if (this.following) this.#go(Number.POSITIVE_INFINITY);
    else if (anchor) this.#go(this.doc.place(anchor));
    this.#emit();
    this.#pump();
  }

  /** The part that is to be drawn. It is asked for once per drawing. */
  visible(): { section: Section; from: number; to: number }[] {
    let from = Math.max(0, this.top - DRAWN);
    let to = this.top + this.viewport + DRAWN;
    if (this.marking && Math.max(to, this.#drawn.to) - Math.min(from, this.#drawn.from) <= HELD_ROWS * ROW) {
      from = Math.min(from, this.#drawn.from);
      to = Math.max(to, this.#drawn.to);
    }
    this.#drawn = { from, to };
    const out: { section: Section; from: number; to: number }[] = [];
    for (const section of this.doc.sections) {
      const count = section.open ? (section.window?.lines.length ?? 0) : 0;
      if (section.top >= to || section.top + section.height <= from || !count) {
        out.push({ section, from: 0, to: 0 });
        continue;
      }
      const first = this.doc.at(from);
      const last = this.doc.at(to);
      out.push({
        section,
        from: first?.section === section ? Math.max(0, first.index) : 0,
        to: last?.section === section ? last.index + 1 : count,
      });
    }
    return out;
  }

  /** The first and the last line on the screen. */
  seen(): { from: Line | null; to: Line | null; step: number | null } {
    const top = this.doc.at(this.top + HEAD);
    const end = this.doc.at(this.top + this.viewport);
    let from: Line | null = null;
    let to: Line | null = null;
    if (top && end) {
      for (const section of this.doc.sections) {
        if (section.step < top.section.step || section.step > end.section.step || !section.open) continue;
        const lines = section.window?.lines ?? [];
        from ??= lines[section === top.section ? Math.max(0, top.index) : 0] ?? null;
        to = (section === end.section ? lines[end.index] : lines.at(-1)) ?? to;
      }
    }
    return { from, to, step: top?.section.step ?? null };
  }

  /** The reader has scrolled the page that the server drew: the log opens there, and not where it was to open. */
  moved(top: number, end: boolean) {
    this.#moved = true;
    this.top = top;
    this.goal = null;
    this.following = end && !this.complete && this.doc.sections.some(({ tail }) => tail);
  }

  /** `end`: nothing is below. */
  scrolled(top: number, end = false) {
    if (Math.abs(top - this.top) > 1) {
      const up = top < this.top;
      this.top = top;
      // A window that grows moves the end up, and nobody scrolled.
      if (this.following && up && !end) {
        this.following = false;
        this.#emit();
      } else if (!this.following && !this.complete && !up && top >= this.#bottom() - ROW && this.doc.sections.some(({ tail }) => tail)) {
        // Back at the newest line, the reader wants what comes next.
        this.following = true;
        this.#emit();
      }
    }
    if (this.top - DRAWN / 2 < this.#drawn.from && this.#drawn.from > 0) this.#emit();
    else if (this.top + this.viewport + DRAWN / 2 > this.#drawn.to && this.#drawn.to < this.height) this.#emit();
    else for (const each of this.#movers) each();
    this.#pump();
  }

  /** The port has a size, or another one. */
  sized(viewport: number, columns: number) {
    const phone = globalThis.innerWidth < 768;
    if (viewport === this.viewport && columns === this.doc.columns && phone === this.#phone) return;
    // Every line above may take another height: what the reader has chosen stays where it is, if it is on the screen.
    const spot = this.selection?.to ?? this.current;
    const found = spot && this.#find(spot);
    const y = found?.section.open ? this.doc.topOf(found.section, found.index) - this.top : -1;
    const held = found && y >= 0 && y < this.viewport && !this.following;
    this.change(
      () => {
        this.viewport = viewport;
        this.#phone = phone;
        this.doc.columns = columns;
      },
      !this.#started && !this.#moved ? () => this.#home() : held ? () => this.doc.topOf(found.section, found.index) - Math.min(y, viewport - 2 * ROW) : undefined,
    );
  }

  /** What was drawn is higher than it was worked out to be. */
  measured(sizes: [Line, number][]) {
    if (sizes.length) this.change(() => sizes.forEach(([line, rows]) => this.doc.measured(line, rows)));
  }

  /** Opens or folds the group that a line is the head of. */
  toggleGroup(line: Line) {
    this.change(() => this.doc.toggleGroup(line));
  }

  whole(line: Line) {
    this.change(() => this.doc.makeWhole(line));
  }

  /* What the reader does */

  toggle(step: number) {
    const section = this.doc.of(step);
    this.change(() => {
      section.touched = true;
      section.open = !section.open;
      if (!section.open) {
        if (this.following && section.tail) this.following = false;
        section.reset(null);
      }
    });
  }

  retry(step: number) {
    this.change(() => {
      this.doc.of(step).failed = null;
    });
  }

  unfollow() {
    this.following = false;
    this.#emit();
  }

  toStart() {
    this.#jump++;
    this.following = false;
    const [first] = this.doc.sections;
    this.change(
      () => {
        // Its lines may be a long way behind.
        if (first?.window && !first.begun) first.reset(null);
      },
      () => 0,
    );
  }

  toStep(step: number) {
    this.#jump++;
    this.following = false;
    const section = this.doc.of(step);
    this.change(
      () => {
        section.touched = section.open = true;
        if (section.window && !section.begun) section.reset(null);
      },
      () => section.top,
    );
    this.#aim = section.window ? null : { step, jump: this.#jump };
  }
  /** A step to go to once more when its first lines are there: before, too little stood below its head to bring it to the top. */
  #aim: { step: number; jump: number } | null = null;

  /** Goes to the newest line, and stays there while the log is still written. */
  async toEnd() {
    const jump = ++this.#jump;
    const last = this.doc.sections.findLast(({ step }) => !this.points.length || step <= this.points.at(-1)![4]);
    const pin = () =>
      this.change(
        () => {},
        () => Number.POSITIVE_INFINITY,
      );
    this.following = !this.complete;
    if (last?.open && last.ended) return pin();
    const end = await this.#read(`line=${BEYOND}&limit=1`);
    if (jump !== this.#jump) return;
    if (!end) {
      // A log that has not begun is waited for. Whatever else was wrong may be over in a moment.
      if (!this.#absent && !this.refused) setTimeout(() => jump === this.#jump && this.#started && void this.toEnd(), 2000);
      return this.change(() => {});
    }
    const newest = end.seek?.after ?? 0;
    if (last?.open && last.tail && last.at + PAGE >= newest) return pin();
    const after = Math.max(0, newest - TAIL);
    const pages = await this.#pages(after, newest, jump);
    const step = pages?.at(-1)?.frames.at(-1)?.step;
    if (!pages || step === undefined) {
      this.complete = end.complete;
      return this.change(() => this.#listen(newest));
    }
    this.#drop();
    this.change(
      () => {
        for (const each of this.doc.sections) if (each.tail) each.reset(null);
        const section = this.#adopt(pages, after, step);
        section.open = true;
      },
      () => Number.POSITIVE_INFINITY,
    );
  }

  /** Brings one line to where it is seen. It goes on being read, and the screen stays on the line. */
  async show({ seq, row }: Spot, { select, find }: { select?: Selection | null; /** The `nth` line of the frame that has the text. */ find?: { needle: string; nth: number } } = {}) {
    const jump = ++this.#jump;
    this.following = false;
    let section = this.doc.sections.find(({ open, window }) => open && window?.lines.length && seq >= window.lines[0]!.seq && seq <= window.to);
    if (!section) {
      const after = Math.max(0, seq - 1 - CONTEXT);
      const pages = await this.#pages(after, seq, jump);
      if (jump !== this.#jump) return;
      const frames = pages?.flatMap((page) => page.frames);
      const frame = frames?.findLast((each) => each.seq <= seq) ?? frames?.[0];
      if (!pages || !frame) return this.#o.say("That line is not in the stored log.");
      this.change(() => {
        section = this.#adopt(pages, after, frame.step);
        section.open = section.touched = true;
      });
    }
    const { lines } = section!.window!;
    let index = section!.window!.find(seq, row);
    if (find) {
      const first = section!.window!.find(seq);
      for (let i = first, seen = 0; i >= 0 && i < lines.length && lines[i]!.seq <= seq; i++) {
        if (!isOutput(lines[i]!) || !textOf(lines[i]!).includes(find.needle)) continue;
        index = i;
        if (seen++ === find.nth) break;
      }
    }
    const line = lines[index];
    if (!line) return this.#o.say("That line is not in the stored log.");
    this.doc.reveal(section!, index);
    const y = this.doc.topOf(section!, index);
    const inside = y >= this.top + HEAD + ROW && y <= this.top + this.viewport - 3 * ROW;
    this.change(
      () => {
        if (select !== undefined) this.selection = select;
        if (find) this.current = { seq: line.seq, row: line.row };
      },
      // A line that is on the screen already does not make it move.
      () => (inside ? this.top : this.#before(section!, index)),
    );
    this.#o.say(`Line ${line.number}: ${textOf(line).slice(0, 300)}`);
  }

  /** To what was written at a time, for the map. */
  toTime(ms: number) {
    const seq = frameAt(this.points, ms);
    return this.show({ seq, row: 0 });
  }

  select(line: Line | null, extend = false) {
    const spot = line && { seq: line.seq, row: line.row };
    const from = extend && this.selection ? this.selection.from : spot;
    this.selection = spot && from && { from, to: spot };
    this.#emit();
    if (line) this.#o.say(`Line ${line.number}: ${textOf(line).slice(0, 300)}`);
  }

  /** Moves the selection by one line of output; without one it starts at the top of the screen. */
  step(by: 1 | -1, extend: boolean) {
    const spot = this.selection?.to;
    let at = spot ? this.#find(spot) : null;
    if (at) at = { ...at, index: at.index + by };
    else at = this.doc.at(this.top + HEAD + ROW);
    if (!at) return;
    let line = at.section.window?.lines[at.index];
    while (line && (!isOutput(line) || at.section.marks?.[at.index] === HIDDEN)) line = at.section.window?.lines[(at.index += by)];
    if (!line) return;
    this.select(line, extend);
    const y = this.doc.topOf(at.section, at.index);
    if (y < this.top + HEAD) this.change(() => {}, () => y - HEAD);
    else if (y + 3 * ROW > this.top + this.viewport) this.change(() => {}, () => y + 3 * ROW - this.viewport);
  }

  #find({ seq, row }: Spot) {
    for (const section of this.doc.sections) {
      const index = section.window?.find(seq, row) ?? -1;
      if (index >= 0) return { section, index };
    }
    return null;
  }

  lineAt(spot: Spot): Line | null {
    const found = this.#find(spot);
    return found ? found.section.window!.lines[found.index]! : null;
  }

  range(): [from: Spot, to: Spot] | null {
    if (!this.selection) return null;
    const { from, to } = this.selection;
    return compare(from, to) <= 0 ? [from, to] : [to, from];
  }

  /** The selected lines. Null when they are not all here. */
  selected(): Line[] | null {
    const range = this.range();
    if (!range) return [];
    const [from, to] = range;
    const first = this.#find(from);
    const last = this.#find(to);
    if (!first || !last) return null;
    const between = this.doc.sections.filter(({ step }) => step > first.section.step && step < last.section.step);
    if ((first.section !== last.section && (!first.section.ended || !last.section.begun)) || between.some(({ begun, ended }) => !begun || !ended)) return null;
    return [first.section, ...between, ...(first.section === last.section ? [] : [last.section])]
      .flatMap(({ window }) => window!.lines)
      .filter((line) => isOutput(line) && compare(line, from) >= 0 && compare(line, to) <= 0);
  }

  /** The selected lines as text, read where they are not here. Null when that failed or is more than a clipboard is for. */
  async selectedText(): Promise<string | null> {
    const range = this.range();
    let lines = this.selected();
    if (!lines && range) {
      const [from, to] = range;
      const pages: LogPage[] = [];
      for (let at = from.seq - 1; at < to.seq; ) {
        const page = pages.length < COPIED ? await this.#read(`after=${at}&limit=${PAGE}`) : null;
        if (!page) return null;
        pages.push(page);
        if (page.next_after === null) break;
        at = page.next_after;
      }
      const steps = [...new Set(pages.flatMap((page) => page.frames.map(({ step }) => step)))];
      lines = steps.flatMap((step) => {
        const window = new LogWindow(from.seq - 1);
        for (const page of pages) window.append(stepOf(page, step), []);
        return window.lines.filter((line) => compare(line, from) >= 0 && compare(line, to) <= 0);
      });
    }
    return lines?.map(textOf).join("\n") ?? null;
  }

  /* Reading */

  #deleted({ expired_ms, deleted_by }: Partial<LogGone>) {
    if (expired_ms !== undefined) this.gone = { expired_ms, deleted_by };
  }

  async #read(query: string): Promise<LogPage | null> {
    const { signal } = this.#life;
    let result: Loaded<LogPage>;
    try {
      result = await this.#o.read(`/api/v1/attempts/${this.#o.attempt}/logs?${query}`, signal);
    } catch (error) {
      if (signal.aborted) return null;
      throw error;
    }
    if (signal.aborted) return null;
    if (result.ok) {
      this.#deleted(result.value);
      this.gaps = result.value.gaps;
      return result.value;
    }
    const { status, message } = result.error;
    if (status === 401 || status === 403) this.refused = result.error;
    // A log that has not begun has nothing to look up. The stream waits for its first line.
    else if (status === 404 || status === 400) {
      this.#absent = true;
      if (this.complete) this.refused = result.error;
    } else this.#o.say(message);
    this.#error = message;
    return null;
  }
  #error = "";
  #absent = false;

  /** All frames after `after` up to `to` at least. */
  async #pages(after: number, to: number, jump: number): Promise<LogPage[] | null> {
    const pages: LogPage[] = [];
    for (let at = after; at < to || !pages.length; ) {
      const page = await this.#read(`after=${at}&limit=${PAGE}`);
      if (!page || jump !== this.#jump) return null;
      pages.push(page);
      if (page.next_after === null) break;
      at = page.next_after;
    }
    return pages;
  }

  /** Makes a step's window out of pages that hold frames of any step. */
  #adopt(pages: LogPage[], after: number, step: number): Section {
    const section = this.doc.of(step);
    const last = pages.at(-1)!;
    const all = pages.flatMap((page) => page.frames);
    const window = new LogWindow(after);
    this.gaps = last.gaps;
    for (const page of pages) window.append(stepOf(page, step), last.gaps);
    if (section.tail) this.#drop();
    section.reset(window);
    section.at = Math.max(window.to, all.findLast((frame) => frame.step === step)?.seq ?? 0);
    section.begun = after === 0 || all.some((frame) => frame.step < step);
    const later = all.some((frame) => frame.step > step);
    if (later) section.ended = true;
    else if (last.next_after === null) this.#caughtUp(section, last);
    for (const frame of all) this.doc.of(frame.step);
    return section;
  }

  /** All of a step that is stored is held. */
  #caughtUp(section: Section, page: { complete: boolean; step_done?: boolean; gaps: [number, number][] }) {
    if (page.complete) this.complete = true;
    if (!page.complete && !page.step_done) {
      section.tail = true;
      return;
    }
    section.ended = true;
    if (page.complete && section === this.doc.sections.findLast(({ window, at }) => window || at)) section.window?.finish(page.gaps);
  }

  #pump() {
    if (!this.#started || this.#life.signal.aborted) return;
    this.#wanted?.();
    if (this.#busy || this.refused || this.gone) return;
    const from = this.top;
    const to = this.top + this.viewport;
    for (const section of this.doc.sections) {
      if (!section.open || section.failed !== null) continue;
      const end = section.top + section.height;
      if (end < from - DRAWN || section.top > to + DRAWN) continue;
      if (!section.window) return void this.#work(section, () => this.#begin(section));
      // What is followed is at its end, and mostly nobody goes back.
      if (!section.begun && this.doc.topOf(section) > (this.following ? from : from - NEAR)) return void this.#work(section, () => this.#back(section));
      if (!section.ended && !section.tail && end < to + NEAR) return void this.#work(section, () => this.#on(section));
    }
    const tail = this.doc.sections.find((section) => section.tail);
    if (!this.complete && !this.#feed && (tail || (this.#absent && !this.doc.sections.some(({ window }) => window)))) this.#listen(tail?.at ?? 0);
  }

  async #work(section: Section, read: () => Promise<(() => void) | null>) {
    this.#busy = true;
    const { turn } = section;
    const { signal } = this.#life;
    let take: (() => void) | null = null;
    try {
      take = await read();
    } finally {
      if (this.#life.signal === signal) this.#busy = false;
    }
    if (signal.aborted) return;
    if (section.turn !== turn) return this.#pump();
    const aimed = this.#aim?.step === section.step && this.#aim.jump === this.#jump;
    if (aimed) this.#aim = null;
    this.change(() => {
      if (take) take();
      else if (this.complete || !this.#absent) section.failed = this.#error;
      else {
        // The log has not begun.
        section.reset(new LogWindow());
        section.begun = section.tail = true;
      }
      this.#release(section);
    }, aimed ? () => section.top : undefined);
  }

  async #begin(section: Section) {
    const after = beforeStep(this.points, section.step);
    const page = await this.#read(`step=${section.step}&after=${after}&limit=${PAGE}`);
    return (
      page &&
      (() => {
        section.reset(new LogWindow(after));
        section.begun = true;
        this.#append(section, page);
      })
    );
  }

  async #on(section: Section) {
    const page = await this.#read(`step=${section.step}&after=${section.at}&limit=${PAGE}`);
    return page && (() => this.#append(section, page));
  }

  #append(section: Section, page: LogPage) {
    section.window!.append(page, page.gaps);
    section.at = page.next_after ?? page.frames.at(-1)?.seq ?? section.at;
    if (section.window!.trimStart()) section.begun = false;
    if (page.next_after === null) this.#caughtUp(section, page);
  }

  async #back(section: Section) {
    const window = section.window!;
    const until = window.from;
    const hole = this.gaps.find(([from, to]) => from <= until && to >= until);
    let after = Math.max(0, (hole ? hole[0] - 1 : until) - PAGE);
    let pages: LogPage[] = [];
    let chars = 0;
    for (let at = after; at < until; ) {
      const page = await this.#read(`after=${at}&limit=${PAGE}`);
      if (!page) return null;
      if (chars > BACKWARD_CHARS) {
        pages = [];
        chars = 0;
        after = at;
      }
      for (const { text } of page.frames) chars += text.length;
      pages.push(page);
      at = page.next_after ?? until;
    }
    return () => {
      const frames = pages.flatMap((page) => page.frames);
      window.prepend(pages.map((page) => stepOf(page, section.step)), this.gaps, after);
      section.begun = after === 0 || frames.some(({ step }) => step < section.step);
      if (!window.trimEnd()) return;
      if (section.tail) this.#drop();
      section.at = window.to;
      section.ended = section.tail = false;
    };
  }

  /** Lets go of open steps far from the screen, so that all of them together stay within the bounds of one. */
  #release(but: Section) {
    const lines = () => this.doc.sections.reduce((sum, { window }) => sum + (window?.lines.length ?? 0), 0);
    for (const section of this.doc.sections) {
      if (section === but || !section.window || section.tail || lines() <= LIMITS.lines) continue;
      if (section.top + section.height < this.top - DRAWN || section.top > this.top + this.viewport + DRAWN) section.reset(null);
    }
  }

  /* The end of a log that is still written */

  #drop() {
    this.#feed?.stop.abort();
    clearTimeout(this.#feed?.timer);
    this.#feed = null;
    this.#wanted = null;
  }

  #listen(after: number) {
    this.#drop();
    if (this.complete) return;
    const stop = new AbortController();
    const feed: Feed = { stop, at: after, late: null, drawn: Number.NEGATIVE_INFINITY, took: 0, timer: undefined };
    this.#feed = feed;
    const signal = AbortSignal.any([stop.signal, this.#life.signal]);
    const onLink = (link: Link) => {
      if (signal.aborted || link === this.link) return;
      const lost = link === "busy" || link === "offline";
      this.lostAt = lost ? (this.lostAt ?? Date.now()) : null;
      this.link = link;
      this.#emit();
    };
    void (async () => {
      try {
        for await (const chunk of this.#o.follow(this.#o.attempt, after, { signal, onLink })) {
          if (signal.aborted) return;
          onLink("live");
          this.#gather(chunk, feed);
          // Whoever reads further up does not need it yet, and the controller keeps it.
          while (!this.#near() && !signal.aborted) await new Promise<void>((resolve) => (this.#wanted = resolve));
        }
      } catch (error) {
        if (signal.aborted) return;
        const fault = (error as { fault?: Fault }).fault;
        if (!fault) throw error;
        this.refused = fault;
        this.following = false;
        this.#emit();
      }
    })();
  }

  #near = () => this.following || this.height < this.top + this.viewport + NEAR;

  /** Chunks that come faster than anybody reads are drawn together. The first after a quiet time is drawn at once. */
  #gather(chunk: LogChunk, feed: Feed) {
    const { late } = feed;
    feed.late = late
      ? { ...chunk, frames: late.frames.concat(chunk.frames), first_line: late.first_line ?? chunk.first_line, gaps: chunk.complete ? chunk.gaps : late.gaps.concat(chunk.gaps) }
      : chunk;
    const rest = chunk.complete ? 0 : feed.drawn + Math.min(SELDOM_MS, Math.max(TOGETHER_MS, 10 * feed.took)) - performance.now();
    const draw = () => {
      clearTimeout(feed.timer);
      feed.timer = undefined;
      const { late } = feed;
      feed.late = null;
      const from = (feed.drawn = performance.now());
      if (!late || feed.stop.signal.aborted || this.#life.signal.aborted) return;
      this.#take(late, feed);
      // By then what listens to the store has been drawn.
      setTimeout(() => (feed.took = performance.now() - from));
    };
    if (rest <= 0 || feed.late.frames.length > PAGE) draw();
    else feed.timer ??= setTimeout(draw, rest);
  }

  #take(chunk: LogChunk, feed: { at: number }) {
    this.change(() => {
      const before = feed.at;
      const { frames } = chunk;
      this.gaps = chunk.complete ? chunk.gaps : this.gaps.concat(chunk.gaps.filter(([from]) => !this.gaps.some(([known]) => known === from)));
      for (const step of new Set(frames.map((frame) => frame.step))) {
        const section = this.doc.of(step);
        const part = stepOf(chunk, step);
        for (const each of this.doc.sections) {
          if (each.step >= step) break;
          if (each.tail) {
            each.tail = false;
            each.ended = true;
          }
        }
        const fresh = section.window === null || (section.window.lines.length === 0 && section.tail);
        if (fresh && !section.touched) section.open = true;
        if (fresh && section.open) {
          section.reset(new LogWindow(before));
          section.begun = section.tail = true;
        }
        if (section.tail) {
          section.window!.append(part, this.gaps);
          if (section.window!.trimStart()) section.begun = false;
        }
        section.at = part.frames.at(-1)!.seq;
      }
      const last: LogFrame | undefined = frames.at(-1);
      if (last) {
        feed.at = last.seq;
        const lines = (chunk.first_line ?? 1) - 1 + frames.reduce((sum, { text }) => sum + text.split("\n").length - 1, 0);
        this.points = addPoint(this.points, [last.seq, lines, (this.points.at(-1)?.[2] ?? 0) + frames.reduce((sum, { text }) => sum + text.length, 0), Date.now(), last.step]);
      }
      if (!chunk.complete) return;
      this.#deleted(chunk);
      this.complete = true;
      const end = this.doc.sections.findLast((section) => section.tail);
      end?.window?.finish(this.gaps);
      for (const section of this.doc.sections) {
        if (!section.tail) continue;
        section.tail = false;
        section.ended = true;
      }
    });
    // Only now: the last lines are followed too.
    if (chunk.complete) {
      this.following = false;
      this.#emit();
    }
  }
}
