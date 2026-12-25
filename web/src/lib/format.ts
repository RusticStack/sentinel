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

export function duration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return NONE;
  if (ms < 1000) return `${Math.max(0, Math.round(ms))} ms`;
  if (ms < 9950) return `${(ms / 1000).toFixed(1)} s`;
  // Rounded once, in whole seconds, so no unit can ever read "60".
  const total = Math.round(ms / 1000);
  if (total < 60) return `${total} s`;
  const minutes = Math.floor(total / 60);
  if (minutes < 60) return `${minutes} min ${total % 60} s`;
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** In UTC and without a locale, so the server and every browser write the same text. */
export function utc(ms: number): string {
  const d = new Date(ms);
  const two = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}, ${two(d.getUTCHours())}:${two(d.getUTCMinutes())} UTC`;
}

export function ago(ms: number, now: number): string {
  const seconds = Math.round((now - ms) / 1000);
  if (seconds < 10) return "just now";
  if (seconds < 60) return `${seconds} s ago`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours} h ago`;
  const d = new Date(ms);
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
}

/** For a refusal that says when to come back. */
export function tooMany({ retry_after_ms = 5000 }: { retry_after_ms?: number }): string {
  const seconds = Math.max(1, Math.ceil(retry_after_ms / 1000));
  return `Too many attempts. Try again in ${seconds < 100 ? count(seconds, "second") : count(Math.ceil(seconds / 60), "minute")}.`;
}

export const count = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;
export const words = (s: string) => s.replaceAll("_", " ");
export const shortSha = (sha: string) => sha.slice(0, 10);
/** `run_019a…` to its first eight characters after the prefix: enough to tell accounts and runs apart by eye. */
export const shortId = (id: string) => id.replace(/^([a-z]+_)(.{8}).*$/, "$1$2");
export const refName = (ref: string) => ref.replace(/^refs\/(heads|tags)\//, "");
