import { type NextRequest, NextResponse } from "next/server";
import { GITHUB_RETURNS, githubReturn } from "@/lib/github-app";
import { RETURN_COOKIE, sameOriginPath } from "@/lib/path";
import { isSignedOut, isWay, TRIED_COOKIE, WAY_COOKIE, WAY_SECONDS } from "@/lib/sign-in-way";

const DEV = process.env.NODE_ENV === "development";

/**
 * Gives every page its own script nonce, and notes its address so that a page can send the reader to sign in and back.
 * Nothing is authorized here: the controller decides that, on every read and every change.
 */
export function proxy(request: NextRequest) {
  const { pathname, search, searchParams } = request.nextUrl;
  const wanted = request.cookies.get(RETURN_COOKIE)?.value;
  // GitHub sign-in always comes back to "/": take the reader on to the page they had asked for, once.
  const arrived = wanted !== undefined && pathname === "/" && request.cookies.has("__Host-sentinel_session");
  /** The way through GitHub is over. Only one that signed the person in is offered again. */
  const settle = (response: NextResponse) => {
    const tried = request.cookies.get(TRIED_COOKIE)?.value;
    response.cookies.set(RETURN_COOKIE, "", { path: "/", maxAge: 0 });
    if (tried === undefined) return;
    response.cookies.set(TRIED_COOKIE, "", { path: "/", maxAge: 0 });
    if (arrived && isWay(tried)) response.cookies.set(WAY_COOKIE, tried, { path: "/", maxAge: WAY_SECONDS, sameSite: "lax", secure: true });
  };
  if (arrived && sameOriginPath(wanted) !== "/") {
    const response = NextResponse.redirect(new URL(sameOriginPath(wanted), request.nextUrl));
    settle(response);
    return response;
  }
  const fromGithub = pathname in GITHUB_RETURNS;
  if (fromGithub && request.headers.get("sec-fetch-site") === "cross-site" && request.headers.get("sec-fetch-dest") === "document") {
    return again(pathname, searchParams);
  }
  const nonce = btoa(crypto.randomUUID());
  const policy = [
    "default-src 'none'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${DEV ? " 'unsafe-eval'" : ""}`,
    `style-src 'self' ${DEV ? "'unsafe-inline'" : `'nonce-${nonce}'`}`,
    // Bars stand where a style attribute puts them. In markup that got into a page it could move things, but nothing
    // here lets it run a script or load from another address.
    "style-src-attr 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "base-uri 'none'",
    // Creating the GitHub App ends with a form for GitHub. It is allowed on every page because a page reached by a link
    // inside the interface keeps the policy of the page the visit began on.
    "form-action 'self' https://github.com",
    "frame-ancestors 'none'",
  ].join("; ");
  const headers = new Headers(request.headers);
  // Next reads the nonce back out of the policy and puts it on its own scripts.
  headers.set("content-security-policy", policy);
  headers.set("x-nonce", nonce);
  // What GitHub returned belongs to the session that set out, so nobody is sent to sign in and back with it.
  headers.set("x-sentinel-path", fromGithub ? "/setup/github" : pathname + search);
  // Not from the cookie: Next shows a page the cookies as this function leaves them, and it is deleted below.
  headers.delete("x-sentinel-github");
  if (wanted !== undefined) headers.set("x-sentinel-github", encodeURIComponent(wanted));
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("content-security-policy", policy);
  // Used up: by the arrival, or by the sign-in page, which says that the way through GitHub came to nothing.
  if (arrived || (wanted !== undefined && pathname === "/login")) settle(response);
  // The next person at this browser must not be led to the organization of the last.
  if (isSignedOut(pathname, searchParams.get("reason"))) for (const name of [WAY_COOKIE, TRIED_COOKIE]) response.cookies.set(name, "", { path: "/", maxAge: 0 });
  return response;
}

/**
 * Sends the browser to the same address once more. The session cookie is `SameSite=Strict`, so a visit that starts on
 * github.com arrives without it and would look signed out; the visit this page starts carries it. Only values of the
 * expected shape go on, and all of those are safe inside an attribute.
 */
function again(pathname: string, query: URLSearchParams): NextResponse {
  const to = `${pathname}?${new URLSearchParams(githubReturn(pathname, query)).toString().replaceAll("&", "&amp;")}`;
  return new NextResponse(
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=${to}"><title>Sentinel</title></head><body><p><a href="${to}">Continue to Sentinel</a></p></body></html>`,
    {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "private, no-store",
        "content-security-policy": "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      },
    },
  );
}

export const config = {
  // Everything but files and the two routes that answer with JSON.
  matcher: ["/((?!_next/static/|aggregate/|healthz$|icon.svg$).*)"],
};
