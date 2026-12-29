/**
 * How somebody last signed in with this browser: "password", "github" through the shared App, or the random part of the
 * address of the one organization whose App they used. For somebody whose session ran out and who comes back by a link to
 * a run. Signing out forgets it. It has no name in it, and nothing is kept of a sign-in that did not succeed.
 */
export const WAY_COOKIE = "sentinel-sign-in";
/** Counted from the sign-in, in seconds. A session lasts 7 days at most, and this leaves three weeks away after it. */
export const WAY_SECONDS = 30 * 86_400;
/** The same of a way to GitHub that has begun. It becomes the other one when the person comes back signed in. */
export const TRIED_COOKIE = "sentinel-sign-in-tried";

/** Where a sign-out that somebody asked for leads. The proxy forgets the way there; the scripts of every page would carry it. */
export const isSignedOut = (path: string, reason: string | null) => path === "/login" && (reason === "signed-out" || reason === "password-changed");

/** In the browser, for so many seconds; 0 forgets it. */
export function keep(name: string, value: string, seconds: number) {
  document.cookie = `${name}=${value}; Path=/; Max-Age=${seconds}; SameSite=Lax${location.protocol === "https:" ? "; Secure" : ""}`;
}

const CODE = /^[0-9a-f]{32}$/;

/** The random part of an organization's sign-in address, or null for anything else. */
export const codeOf = (value: unknown): string | null => (typeof value === "string" && CODE.test(value) ? value : null);

export const isWay = (value: unknown): value is string => value === "password" || value === "github" || codeOf(value) !== null;

/** The way that begins at `start`, as `signInStart` answers it. */
export const wayAt = (start: string): string => codeOf(new URLSearchParams(start.split("?")[1]).get("organization")) ?? "github";

export interface GithubWay {
  href: string;
  /** It is how this browser signed in last. */
  last: boolean;
}

/** The ways to GitHub that a sign-in page offers: the last one first, if its address still leads there, then that of the page. */
export function githubWays(last: string | undefined, own: string | null, general: string | null): GithubWay[] {
  const remembered = own && codeOf(last) && wayAt(own) === last ? own : null;
  const ways: GithubWay[] = remembered ? [{ href: remembered, last: true }] : [];
  if (general && general !== remembered) ways.push({ href: general, last: !remembered && wayAt(general) === last });
  return ways;
}
