/** Choices the server must know before the first byte, so that nothing on the page jumps or changes colour. */
export type Theme = "system" | "light" | "dark";
export const THEME_COOKIE = "sentinel-theme";
export const themeOf = (value: string | undefined): Theme => (value === "light" || value === "dark" ? value : "system");

/** The organization that Overview, Runs, Queue, Workers and History are about; without it, all of the reader's. */
export const SCOPE_COOKIE = "sentinel-scope";
/** "collapsed", or nothing. */
export const SIDEBAR_COOKIE = "sentinel-sidebar";

/** In the browser. An empty value forgets it. */
export function remember(name: string, value: string) {
  const secure = location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${name}=${value}; Path=/; Max-Age=${value ? 31536000 : 0}; SameSite=Lax${secure}`;
}
