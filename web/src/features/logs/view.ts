/**
 * Draws a `LogWindow` and decides what to read next. Plain DOM: only the rows on screen exist, and React would
 * otherwise reconcile them on every scroll frame.
 */
import { get } from "@/api/browser.ts";
import { type Link, type LogChunk, logChunks, Refused } from "@/api/live.ts";
import type { Fault } from "@/api/loaded.ts";
import type { AttemptId, LogPage } from "@/api/types.ts";
import { plain, settled, spans } from "./ansi.ts";
import { type Line, LogWindow, type Stretch, visibleText } from "./window.ts";

export type Start = "start" | "end" | { seq: number; row: number };

export interface Status {
  /** The view stays at the newest line. */
  following: boolean;
  /** The last line of a finished log is held. */
  ended: boolean;
  link: Link;
  /** Ranges of output that were never stored. */
  gaps: number;
  empty: boolean;
  expired: boolean;
  /** The step being read: the newest one while following, else that of the topmost visible line. */
  step: number | null;
  /** The step of the newest line that is held. */
  newest: number | null;
}

export interface ViewOptions {
  attempt: AttemptId;
  start: Start;
  /** The attempt goes on, so there is a newest line to follow. The end of the log says when that is over. */
  growing: boolean;
  stepName: (step: number) => string;
  hrefOf: (line: Line) => string;
  onStatus: (status: Status) => void;
  onSelect: (line: Line | null) => void;
  onRefused: (fault: Fault) => void;
  /** One sentence for assistive technology. */
  say: (text: string) => void;
}

const OVERSCAN = 20;
/** Rows between the screen and the end of the window at which more is read. */
const MARGIN = 2000;
/** Frames per backward read, the most the controller gives. */
const PAGE_FRAMES = 500;
const CONTEXT_FRAMES = 100;
const TAIL_FRAMES = 300;
const SHOWN_CHARS = 2000;
/** One backward read may cost this much text before it is cut short. */
const BACKWARD_CHARS = 4 << 20;
/** Past the last line of any log: the controller answers with the log's last frame. */
const BEYOND = Number.MAX_SAFE_INTEGER;

interface Row {
  el: HTMLElement;
  gutter: HTMLAnchorElement;
  text: HTMLElement;
  line: Line | null;
  chars: number;
  index: number;
  version: number;
}

export class LogView {
  #o: ViewOptions;
  #port: HTMLElement;
  #space: HTMLElement;
  #rows: Row[] = [];
  #rowHeight = 18;
  #window = new LogWindow();
  #gaps: [number, number][] = [];
  /** Nothing will be added to the log, so there is nothing to follow. */
  #complete: boolean;
  #needle = "";
  #selected: { seq: number; row: number } | null = null;
  /** Raised when what a row shows may change without its line changing. */
  #version = 0;
  #frame = 0;
  #expectedTop = 0;
  #life = new AbortController();
  #resize: ResizeObserver;

  /** Reads of an abandoned window are recognised by its number and dropped. */
  #epoch = 0;
  #feed: { chunks: AsyncGenerator<LogChunk>; stop: AbortController } | null = null;
  #forward = false;
  #backward = false;

  #status: Status = { following: false, ended: false, link: "live", gaps: 0, empty: false, expired: false, step: null, newest: null };

  constructor(host: HTMLElement, options: ViewOptions) {
    this.#o = options;
    this.#complete = !options.growing;
    this.#space = document.createElement("div");
    this.#space.className = "log-space";
    this.#port = host;
    host.replaceChildren(this.#space);
    const { signal } = this.#life;
    host.addEventListener("scroll", () => this.#scrolled(), { passive: true, signal });
    host.addEventListener("keydown", (event) => this.#key(event), { signal });
    host.addEventListener("click", (event) => this.#click(event), { signal });
    this.#resize = new ResizeObserver(() => {
      this.#measure();
      this.#draw();
    });
    this.#resize.observe(host);
    this.#measure();
    const { start } = options;
    if (start === "start") this.#draw();
    else if (start === "end") void this.toEnd();
    else void this.show(start.seq, start.row);
  }

  destroy() {
    this.#epoch++;
    this.#life.abort();
    this.#feed?.stop.abort();
    this.#resize.disconnect();
    cancelAnimationFrame(this.#frame);
  }

  /** Goes to the newest line, and stays there while the log is still being written. */
  async toEnd() {
    if (this.#status.ended) return this.#pin();
    this.#set({ following: true });
    const tail = await this.#seek(`line=${BEYOND}&limit=1`);
    if (tail === null) return;
    this.#complete = tail.complete;
    const last = tail.seek?.after ?? 0;
    if (this.#window.lines.length && this.#window.to >= last) return this.#pin();
    this.#restart(Math.max(0, last - TAIL_FRAMES));
  }

  async toStart() {
    this.#set({ following: false });
    if (this.#window.from > 0) this.#restart(0);
    this.#scrollTo(0);
  }

  async toStep(step: number) {
    this.#set({ following: false });
    const held = this.#window.lines.findIndex((line) => line.kind === "step" && line.step === step);
    // A header at the very top may stand for a step that began before the window.
    if (held > 0 || (held === 0 && this.#window.from === 0)) return this.#scrollTo(held * this.#rowHeight);
    const page = await this.#seek(`step=${step}&after=0&limit=1`);
    if (page === null) return;
    const first = page.frames[0]?.seq;
    if (first === undefined) return this.#o.say(`${this.#o.stepName(step)} has printed nothing.`);
    this.#restart(first - 1);
    this.#scrollTo(0);
  }

  /** Brings one line into view and selects it. The log keeps being read, but the view stays on the line. */
  async show(seq: number, row = 0) {
    this.#set({ following: false });
    if (seq <= this.#window.from || seq > this.#window.to) {
      this.#restart(Math.max(0, seq - 1 - CONTEXT_FRAMES));
      const epoch = this.#epoch;
      while (epoch === this.#epoch && this.#window.to < seq && !this.#status.ended) await this.#read();
      if (epoch !== this.#epoch) return;
    }
    const index = this.#window.find(seq, row);
    const line = this.#window.lines[index];
    if (!line) return this.#o.say("That line is not in the stored log.");
    this.#select(line);
    this.#scrollTo(Math.max(0, index * this.#rowHeight - this.#port.clientHeight / 3));
  }

  /** Brings the `nth` line of a frame that holds `needle` into view. */
  async showMatch(seq: number, nth: number, needle: string) {
    await this.show(seq);
    const first = this.#window.find(seq);
    if (first < 0) return;
    let seen = 0;
    for (let i = first; this.#window.lines[i]?.seq === seq; i++) {
      const line = this.#window.lines[i]!;
      if (line.row >= 0 && visibleText(line).includes(needle) && seen++ === nth) return this.show(seq, line.row);
    }
  }

  highlight(needle: string) {
    this.#needle = needle;
    this.#version++;
    this.#draw();
  }

  clearSelection() {
    this.#select(null);
  }

  /* Reading */

  #restart(after: number) {
    this.#abandon();
    this.#window = new LogWindow(after);
    this.#layout();
    // The empty space takes the scroll position with it, which must not pass for the reader scrolling away.
    this.#scrollTo(0);
  }

  /** Drops the reads in flight; the next one starts where the window now ends. */
  #abandon() {
    this.#epoch++;
    this.#feed?.stop.abort();
    this.#feed = null;
    this.#forward = this.#backward = false;
    this.#set({ ended: false });
  }

  async #seek(query: string): Promise<LogPage | null> {
    const epoch = ++this.#epoch;
    this.#feed?.stop.abort();
    this.#feed = null;
    this.#forward = this.#backward = false;
    let page: LogPage | null = null;
    try {
      const result = await get<LogPage>(`/api/v1/attempts/${this.#o.attempt}/logs?${query}`, this.#life.signal);
      if (epoch !== this.#epoch) return null;
      if (result.ok) {
        page = result.value;
        this.#gaps = page.gaps;
      }
      else if (result.error.status === 401 || result.error.status === 403) this.#o.onRefused(result.error);
      // A log that has not been begun has no lines to look up; the ordinary read below waits for its first.
      else if (result.error.status !== 400 && result.error.status !== 404) this.#o.say(result.error.message);
    } catch {
      return null;
    }
    // Whatever came of the lookup, the window that is shown must keep growing.
    this.#draw();
    return page;
  }

  /** Reads one stretch past the end of the window. Resolves when it is in. */
  async #read(): Promise<void> {
    if (this.#forward || this.#status.ended) return;
    this.#forward = true;
    const epoch = this.#epoch;
    if (!this.#feed) {
      const stop = new AbortController();
      const onLink = (link: Link) => epoch === this.#epoch && this.#set({ link });
      this.#feed = { stop, chunks: logChunks(this.#o.attempt, this.#window.to, { signal: stop.signal, onLink }) };
    }
    try {
      const { value: chunk } = await this.#feed.chunks.next();
      if (epoch !== this.#epoch || !chunk) return;
      this.#forward = false;
      this.#take(chunk);
    } catch (error) {
      if (epoch !== this.#epoch) return;
      this.#set({ ended: true, following: false });
      if (error instanceof Refused) this.#o.onRefused(error.fault);
      else throw error;
    }
  }

  #take(chunk: LogChunk) {
    // A stretch names the gaps it passes; the end names them all.
    this.#gaps = chunk.complete ? chunk.gaps : this.#gaps.concat(chunk.gaps.filter(([from]) => !this.#gaps.some(([known]) => known === from)));
    const ended = chunk.complete;
    this.#complete ||= ended;
    this.#window.append(chunk, this.#gaps);
    const gone = this.#window.trimStart();
    const { following } = this.#status;
    this.#layout(-gone);
    if (following) this.#pin();
    this.#set({
      ended,
      following: following && !ended,
      gaps: this.#gaps.length,
      expired: chunk.expired_ms !== undefined,
      empty: ended && this.#window.from === 0 && this.#window.lines.length === 0,
    });
  }

  async #readBack() {
    if (this.#backward || this.#window.from === 0) return;
    this.#backward = true;
    const epoch = this.#epoch;
    const until = this.#window.from;
    const hole = this.#gaps.find(([from, to]) => from <= until && to >= until);
    let after = Math.max(0, (hole ? hole[0] - 1 : until) - PAGE_FRAMES);
    let pages: Stretch[] = [];
    let chars = 0;
    try {
      for (let at = after; at < until; ) {
        const result = await get<LogPage>(
          `/api/v1/attempts/${this.#o.attempt}/logs?after=${at}&limit=${PAGE_FRAMES}`,
          this.#life.signal,
        );
        if (epoch !== this.#epoch) return;
        // The next scroll asks again.
        if (!result.ok) return this.#o.say(`Earlier lines could not be read: ${result.error.message}`);
        const page = result.value;
        if (chars > BACKWARD_CHARS) {
          pages = [];
          chars = 0;
          after = at;
        }
        for (const frame of page.frames) chars += frame.text.length;
        pages.push(page);
        this.#gaps = page.gaps;
        at = page.next_after ?? until;
      }
      const gained = this.#window.prepend(pages, this.#gaps, after);
      const gone = this.#window.trimEnd();
      if (gone) this.#abandon();
      this.#layout(gained);
    } catch {
      // Aborted with the view.
    } finally {
      if (epoch === this.#epoch) this.#backward = false;
    }
  }

  /* Drawing */

  #measure() {
    const height = Number.parseFloat(getComputedStyle(this.#port).getPropertyValue("line-height"));
    if (height && height !== this.#rowHeight) {
      this.#rowHeight = height;
      this.#version++;
      this.#layout();
    }
  }

  /** Fits the scroll range to the window; `shift` lines were added above what is on screen. */
  #layout(shift = 0) {
    // Read first: a shorter space moves the scroll position by itself.
    const top = this.#port.scrollTop + shift * this.#rowHeight;
    this.#space.style.height = `${this.#window.lines.length * this.#rowHeight}px`;
    if (shift) this.#scrollTo(Math.max(0, top));
    this.#draw();
  }

  #scrollTo(top: number) {
    this.#port.scrollTop = top;
    this.#expectedTop = this.#port.scrollTop;
    this.#draw();
  }

  #pin() {
    this.#scrollTo(this.#port.scrollHeight);
  }

  #scrolled() {
    const top = this.#port.scrollTop;
    if (Math.abs(top - this.#expectedTop) > 2) {
      const atEnd = top + this.#port.clientHeight >= this.#port.scrollHeight - this.#rowHeight;
      if (this.#status.following && top < this.#expectedTop) this.#set({ following: false });
      // Back at the newest line of a log still being written, the reader wants what comes next.
      else if (atEnd && !this.#complete && this.#window.lines.length) this.#set({ following: true });
      this.#expectedTop = top;
    }
    this.#draw();
  }

  #nearEnd() {
    const bottom = (this.#port.scrollTop + this.#port.clientHeight) / this.#rowHeight;
    return bottom + MARGIN >= this.#window.lines.length;
  }

  #draw() {
    if (!this.#frame) {
      this.#frame = requestAnimationFrame(() => {
        this.#frame = 0;
        this.#paint();
      });
    }
  }

  #paint() {
    const { lines } = this.#window;
    const top = this.#port.scrollTop / this.#rowHeight;
    const first = Math.max(0, Math.floor(top) - OVERSCAN);
    const last = Math.min(lines.length, Math.ceil(top + this.#port.clientHeight / this.#rowHeight) + OVERSCAN);
    const count = Math.max(0, last - first);
    while (this.#rows.length < count) this.#rows.push(this.#newRow());
    for (const row of this.#rows.splice(count)) row.el.remove();
    // A line keeps its row while it stays on screen, so scrolling by one line writes one row.
    for (let index = first; index < last; index++) this.#paintRow(this.#rows[index % count]!, index, lines[index]!);
    const newest = lines.at(-1)?.step ?? null;
    const step = this.#status.following ? newest : (lines[Math.min(Math.floor(top), lines.length - 1)]?.step ?? null);
    this.#set({ step, newest });
    if (this.#status.following || this.#nearEnd()) void this.#read();
    if (first < MARGIN && !this.#status.following) void this.#readBack();
  }

  #newRow(): Row {
    const el = document.createElement("div");
    const gutter = document.createElement("a");
    // Reached with the arrow keys instead: a tab stop on every line would bury the rest of the page.
    gutter.tabIndex = -1;
    gutter.className = "log-number";
    const text = document.createElement("span");
    text.className = "log-text";
    el.append(gutter, text);
    this.#space.append(el);
    return { el, gutter, text, line: null, chars: -1, index: -1, version: -1 };
  }

  #paintRow(row: Row, index: number, line: Line) {
    if (row.index !== index) {
      row.index = index;
      row.el.style.transform = `translateY(${index * this.#rowHeight}px)`;
    }
    if (row.line === line && row.chars === line.text.length && row.version === this.#version) return;
    row.line = line;
    row.chars = line.text.length;
    row.version = this.#version;
    const selected = this.#selected?.seq === line.seq && this.#selected.row === line.row;
    row.el.className = `log-row log-${line.kind}${selected ? " log-selected" : ""}`;
    if (line.kind === "step" || line.kind === "gap") {
      row.gutter.removeAttribute("href");
      row.gutter.textContent = "";
      row.text.textContent = line.kind === "step" ? this.#o.stepName(line.step) : line.text;
      return;
    }
    row.gutter.href = this.#o.hrefOf(line);
    row.gutter.textContent = String(line.number);
    this.#fill(row.text, line);
  }

  #fill(node: HTMLElement, line: Line) {
    node.replaceChildren();
    if (line.kind === "stderr") {
      const label = document.createElement("span");
      label.className = "sr-only";
      label.textContent = "stderr: ";
      node.append(label);
    }
    const raw = settled(line.text);
    if (this.#needle) this.#mark(node, plain(raw));
    else {
      let room = SHOWN_CHARS;
      for (const span of spans(raw)) {
        if (room <= 0) break;
        const text = span.text.slice(0, room);
        room -= text.length;
        if (!span.look) node.append(text);
        else {
          const el = document.createElement("span");
          el.className = span.look;
          el.textContent = text;
          node.append(el);
        }
      }
    }
    const more = raw.length > SHOWN_CHARS ? plain(raw).length - SHOWN_CHARS : 0;
    if (more > 0) {
      const el = document.createElement("span");
      el.className = "log-more";
      el.textContent = ` … ${more.toLocaleString("en")} more characters: select the line to read them`;
      node.append(el);
    }
  }

  #mark(node: HTMLElement, text: string) {
    let at = 0;
    for (let hit; at < SHOWN_CHARS && (hit = text.indexOf(this.#needle, at)) >= 0 && hit < SHOWN_CHARS; ) {
      const mark = document.createElement("mark");
      mark.textContent = this.#needle;
      node.append(text.slice(at, hit), mark);
      at = hit + this.#needle.length;
    }
    if (at < SHOWN_CHARS) node.append(text.slice(at, SHOWN_CHARS));
  }

  /* Selecting */

  #select(line: Line | null) {
    this.#selected = line && { seq: line.seq, row: line.row };
    this.#version++;
    this.#draw();
    this.#o.onSelect(line);
    if (line) this.#o.say(`Line ${line.number}: ${visibleText(line).slice(0, 300)}`);
  }

  #click(event: MouseEvent) {
    // A modified click opens the line's address the way it would any link.
    if (event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const target = event.target as Element;
    const row = this.#rows.find((candidate) => candidate.el.contains(target));
    if (!row?.line || row.line.row < 0) return;
    const onNumber = row.gutter.contains(target);
    if (onNumber) event.preventDefault();
    if (onNumber || (row.line.text.length > SHOWN_CHARS && !getSelection()?.toString())) this.#select(row.line);
  }

  #key(event: KeyboardEvent) {
    if (event.metaKey || event.ctrlKey || event.altKey) return;
    if (event.key === "Home") void this.toStart();
    else if (event.key === "End") void this.toEnd();
    else if (event.key === "Enter" && event.target === this.#port && !this.#selected) this.#step(0);
    else if (event.key === "ArrowDown" && this.#selected) this.#step(1);
    else if (event.key === "ArrowUp" && this.#selected) this.#step(-1);
    else if (event.key === "Escape" && this.#selected) this.#select(null);
    else return;
    event.preventDefault();
  }

  /** Moves the selection by one line of output; without one it starts at the top of the screen. */
  #step(by: -1 | 0 | 1) {
    const { lines } = this.#window;
    const from = this.#selected ? this.#window.find(this.#selected.seq, this.#selected.row) : -1;
    let index = from < 0 ? Math.ceil(this.#port.scrollTop / this.#rowHeight) : from + by;
    while (lines[index] && lines[index]!.row < 0) index += by || 1;
    const line = lines[index];
    if (!line) return;
    this.#select(line);
    const y = index * this.#rowHeight;
    if (y < this.#port.scrollTop) this.#scrollTo(y);
    else if (y + this.#rowHeight * 2 > this.#port.scrollTop + this.#port.clientHeight) {
      this.#scrollTo(y + this.#rowHeight * 2 - this.#port.clientHeight);
    }
  }

  #set(change: Partial<Status>) {
    const status = this.#status;
    if ((Object.keys(change) as (keyof Status)[]).every((key) => status[key] === change[key])) return;
    this.#status = { ...status, ...change };
    this.#o.onStatus(this.#status);
  }
}
