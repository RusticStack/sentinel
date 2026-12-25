const CONTROL = /[\u0000-\u001f\u007f\\]/;
const BASE = "http://same-origin.invalid";

/** `value` when it is a path on this origin. `//host` and backslash forms resolve to another one and are refused. */
export function sameOriginPath(value: unknown, fallback = "/"): string {
  if (typeof value !== "string" || value.length > 2048) return fallback;
  if (!value.startsWith("/") || value.startsWith("//") || CONTROL.test(value)) return fallback;
  try {
    return new URL(value, BASE).origin === BASE ? value : fallback;
  } catch {
    return fallback;
  }
}

/** GitHub sign-in always ends at `/`; this cookie carries the page the person wanted through that round trip. */
export const RETURN_COOKIE = "sentinel-return";

export function returnCookie(path: string | null, secure: boolean): string {
  const value = path === null ? "" : encodeURIComponent(sameOriginPath(path));
  return `${RETURN_COOKIE}=${value}; Path=/; Max-Age=${path === null ? 0 : 600}; SameSite=Lax${secure ? "; Secure" : ""}`;
}

export const loginPath = (next: string) => {
  const path = sameOriginPath(next);
  return path === "/" ? "/login" : `/login?next=${encodeURIComponent(path)}`;
};
