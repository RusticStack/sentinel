import "server-only";
import { cookies, headers } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { cache } from "react";
import { type Fault, faultOf, type Loaded, loaded, UNREACHABLE } from "@/api/loaded";
import type { Me, Tenants } from "@/api/types";
import { loginPath } from "@/lib/path";
import { clientAddress } from "./address";

const CONTROLLER = process.env.SENTINEL_API || "http://127.0.0.1:7080";
export const SESSION = "__Host-sentinel_session";
const TIMEOUT_MS = 10_000;
/** The controller serves 64 connections in all; page renders may not take them from browsers and workers. */
const AT_ONCE = 16;

let running = 0;
const waiting: (() => void)[] = [];

async function slot<T>(work: () => Promise<T>): Promise<T> {
  if (running >= AT_ONCE) await new Promise<void>((resolve) => waiting.push(resolve));
  else running++;
  try {
    return await work();
  } finally {
    // The slot passes straight to the next in line, so a newcomer cannot overtake it.
    const next = waiting.shift();
    if (next) next();
    else running--;
  }
}

/** `forward` names the header that tells the receiver which browser this is for. */
async function send<T>(url: string, forward: string | undefined): Promise<Loaded<T>> {
  const [jar, incoming] = await Promise.all([cookies(), headers()]);
  const session = jar.get(SESSION)?.value;
  const address = forward && clientAddress(incoming);
  try {
    return await slot(async () => {
      // Not `AbortSignal.timeout`: its timer runs on after the answer, and holds the whole page render until it ends.
      const stop = new AbortController();
      const timer = setTimeout(() => stop.abort(), TIMEOUT_MS);
      try {
        const response = await fetch(url, {
          // Personal data: never in a shared cache.
          cache: "no-store",
          redirect: "error",
          signal: stop.signal,
          headers: {
            accept: "application/json",
            ...(session ? { cookie: `${SESSION}=${session}` } : null),
            ...(address ? { [forward]: address } : null),
          },
        });
        return response.ok ? loaded((await response.json()) as T) : { ok: false, error: await faultOf(response) };
      } finally {
        clearTimeout(timer);
      }
    });
  } catch {
    return { ok: false, error: UNREACHABLE };
  }
}

/** One read of the controller's API with the caller's session. */
export const read = <T>(path: string) => send<T>(CONTROLLER + path, "x-forwarded-for");

/** One read of an aggregate route of this same server. */
export function readAggregate<T>(path: string): Promise<Loaded<T>> {
  const bound = process.env.HOSTNAME;
  const host = !bound || bound === "0.0.0.0" || bound === "::" ? "127.0.0.1" : bound.includes(":") ? `[${bound}]` : bound;
  return send<T>(`http://${host}:${process.env.PORT || 3000}${path}`, process.env.SENTINEL_CLIENT_IP_HEADER);
}

/** The path of the page being rendered, which `proxy.ts` notes for the way back from signing in. */
export async function currentPath(): Promise<string> {
  return (await headers()).get("x-sentinel-path") ?? "/";
}

/** Sends the reader to sign in, or to "not found"; any other failure is for the page to show. */
export async function required<T>(result: Loaded<T>): Promise<Loaded<T>> {
  if (!result.ok) await leave(result.error);
  return result;
}

async function leave(fault: Fault) {
  if (fault.status === 401) redirect(loginPath(await currentPath()) as "/login");
  if (fault.status === 404 || fault.code === "invalid_request" || fault.code === "invalid_cursor") notFound();
}

export interface Session {
  me: Me;
  tenants: Tenants["tenants"];
}

/** Read once per page render, however many components ask. */
export const session = cache(async (): Promise<Loaded<Session>> => {
  const [me, tenants] = await Promise.all([read<Me>("/api/v1/me"), read<Tenants>("/api/v1/tenants")]);
  if (!me.ok) return me;
  if (!tenants.ok) return tenants;
  return loaded({ me: me.value, tenants: tenants.value.tenants });
});
