/** An unmeasured value is an em dash, never a zero. */
export const NONE = "—";

export function bytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return NONE;
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let value = n;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${unit && value < 10 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
}

/** A length in a sentence: `8.4 s`, `42 s`, `3 min 24 s`, `1 h 2 min`. */
export function duration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return NONE;
  if (ms < 9950) return short(ms);
  // Rounded once, in whole seconds, so no unit can ever read "60".
  const total = Math.round(ms / 1000);
  const minutes = Math.floor(total / 60);
  if (!minutes) return `${total} s`;
  if (minutes < 60) return total % 60 ? `${minutes} min ${total % 60} s` : `${minutes} min`;
  return minutes % 60 ? `${Math.floor(minutes / 60)} h ${minutes % 60} min` : `${minutes / 60} h`;
}

const short = (ms: number) => `${(Math.max(0, ms) / 1000).toFixed(1)} s`;
const two = (n: number) => String(n).padStart(2, "0");

/** A length in a column, where it is compared with the ones above and below: `8.4 s`, `0:42`, `3:24`, `1:02:10`. */
export function clock(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return NONE;
  return ms < 9950 ? short(ms) : counter(ms);
}

/** One that runs, in whole seconds from the start, so that its text does not change its form: `0:08`. */
export function counter(ms: number): string {
  const total = Math.max(0, Math.round(ms / 1000));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor(total / 60) % 60;
  return hours ? `${hours}:${two(minutes)}:${two(total % 60)}` : `${minutes}:${two(total % 60)}`;
}

/** A mark on an axis: `0:30`, `5:00`, `1 h`, `1 h 30`. */
export function mark(ms: number): string {
  if (ms < 3_600_000) return counter(ms);
  const minutes = Math.round(ms / 60_000);
  return minutes % 60 ? `${Math.floor(minutes / 60)} h ${two(minutes % 60)}` : `${minutes / 60} h`;
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** In UTC and without a locale, so the server and every browser write the same text. */
export function utc(ms: number): string {
  const d = new Date(ms);
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}, ${two(d.getUTCHours())}:${two(d.getUTCMinutes())} UTC`;
}

/** A day as the controller writes it, "2026-12-27", which has no time and so no zone. */
export function day(iso: string): string {
  const [year, month, date] = iso.split("-");
  return `${Number(date)} ${MONTHS[Number(month) - 1]} ${year}`;
}

const DAY = 86_400_000;
/** A few hours are said as such also across midnight. */
const SHORT_NIGHT = 6;

/** "just now", "23 min ago", "5 h ago", "yesterday 14:02", then the date. `zone`: minutes that the reader's clock is behind UTC. */
export function ago(ms: number, now: number, zone = 0): string {
  const minutes = Math.floor((now - ms) / 60_000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  const own = ms - zone * 60_000;
  const back = Math.floor((now - zone * 60_000) / DAY) - Math.floor(own / DAY);
  const hours = Math.floor(minutes / 60);
  if (back < 1 || hours < SHORT_NIGHT) return `${hours} h ago`;
  const d = new Date(own);
  const time = `${two(d.getUTCHours())}:${two(d.getUTCMinutes())}`;
  if (back === 1) return `yesterday ${time}`;
  const day = `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]}`;
  // A year only where leaving it out would mislead.
  return back < 300 ? `${day}, ${time}` : `${day} ${d.getUTCFullYear()}`;
}

/** To the second on the reader's own clock: "28 Dec 2026, 14:02:31". */
export function exactly(ms: number, zone: number): string {
  const d = new Date(ms - zone * 60_000);
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}, ${two(d.getUTCHours())}:${two(d.getUTCMinutes())}:${two(d.getUTCSeconds())}`;
}

/** The time of day on the reader's own clock: "14:02". */
export const timeOfDay = (ms: number, zone: number) => exactly(ms, zone).slice(-8, -3);

/** For a refusal that says when to come back. */
export function tooMany({ retry_after_ms = 5000 }: { retry_after_ms?: number }, what = "attempts"): string {
  const seconds = Math.max(1, Math.ceil(retry_after_ms / 1000));
  return `Too many ${what}. Try again in ${seconds < 100 ? count(seconds, "second") : count(Math.ceil(seconds / 60), "minute")}.`;
}

/** `87 %`, with a space that does not break. */
export const percent = (share: number) => `${Math.round(share * 100)}\u202f%`;

export const count = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;
export const words = (s: string) => s.replaceAll("_", " ");
/** As git shortens it. */
export const shortSha = (sha: string) => sha.slice(0, 7);
/** `run_019a…` to its first eight characters after the prefix: enough to tell accounts and runs apart by eye. */
export const shortId = (id: string) => id.replace(/^([a-z]+_)(.{8}).*$/, "$1$2");
export const refName = (ref: string) => ref.replace(/^refs\/(heads|tags)\//, "");
