import { type NextRequest, NextResponse } from "next/server";
import { RETURN_COOKIE, sameOriginPath } from "@/lib/path";

const DEV = process.env.NODE_ENV === "development";

/**
 * Gives every page its own script nonce, and notes its address so that a page can send the reader to sign in and back.
 * Nothing is authorized here: the controller decides that, on every read and every change.
 */
export function proxy(request: NextRequest) {
  const wanted = request.cookies.get(RETURN_COOKIE)?.value;
  // GitHub sign-in always comes back to "/": take the reader on to the page they had asked for, once.
  if (wanted && request.nextUrl.pathname === "/" && request.cookies.has("__Host-sentinel_session")) {
    const response = NextResponse.redirect(new URL(sameOriginPath(wanted), request.nextUrl));
    response.cookies.set(RETURN_COOKIE, "", { path: "/", maxAge: 0 });
    return response;
  }
  const nonce = btoa(crypto.randomUUID());
  const policy = [
    "default-src 'none'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${DEV ? " 'unsafe-eval'" : ""}`,
    // The interface writes no style attributes, so markup that got into a page could not restyle it either.
    `style-src 'self' ${DEV ? "'unsafe-inline'" : `'nonce-${nonce}'`}`,
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
  const headers = new Headers(request.headers);
  // Next reads the nonce back out of the policy and puts it on its own scripts.
  headers.set("content-security-policy", policy);
  headers.set("x-sentinel-path", request.nextUrl.pathname + request.nextUrl.search);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("content-security-policy", policy);
  return response;
}

export const config = {
  // Everything but files and the two routes that answer with JSON.
  matcher: ["/((?!_next/static/|aggregate/|healthz$|icon.svg$).*)"],
};
