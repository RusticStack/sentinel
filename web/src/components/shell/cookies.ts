/** Choices the server must know before the first byte, so that nothing on the page jumps or changes colour. */
export type Theme = "system" | "light" | "dark";
export const THEME_COOKIE = "sentinel-theme";
export const themeOf = (value: string | undefined): Theme => (value === "light" || value === "dark" ? value : "system");

/** The organization that Overview, Runs, Queue, Workers and History are about, or `EVERY`. */
export const SCOPE_COOKIE = "sentinel-scope";
/** No organization can have this name. */
export const EVERY = "*";
/** "collapsed", or nothing. */
export const SIDEBAR_COOKIE = "sentinel-sidebar";

/** How the lines of a log are shown: "1" or "0". */
export const LOG_WRAP_COOKIE = "sentinel-log-wrap";
/** The times beside the lines of a log: since the job began, by the reader's clock, or none. */
export type LogTimes = "since" | "clock" | null;
export const LOG_TIMES_COOKIE = "sentinel-log-times";
export const timesOf = (value: string | undefined): LogTimes => (value === "since" || value === "clock" ? value : null);

/** Minutes the reader's clock is behind UTC, for the hours and days the server writes. */
export const ZONE_COOKIE = "sentinel-zone";
export const zoneOf = (value: string | undefined) => (value && /^-?\d{1,3}$/.test(value) ? Number(value) : 0);

/** In the browser, for a year unless `seconds` says otherwise. An empty value forgets it. */
export function remember(name: string, value: string, seconds = 31536000) {
  const secure = location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${name}=${value}; Path=/; Max-Age=${value ? seconds : 0}; SameSite=Lax${secure}`;
}
