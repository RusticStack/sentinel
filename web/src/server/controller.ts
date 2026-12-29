import "server-only";
import { cookies, headers } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { cache } from "react";
import { type Fault, faultOf, type Loaded, loaded, UNREACHABLE } from "@/api/loaded";
import type { Me, Tenants } from "@/api/types";
import { loginPath } from "@/lib/path";
import { clientAddress } from "./address";
import { shares } from "./shares";

const CONTROLLER = process.env.SENTINEL_API || "http://127.0.0.1:7080";
export const SESSION = "__Host-sentinel_session";
const TIMEOUT_MS = 10_000;
/** Somebody who saves a file waits longer than somebody who opens a page. */
const PATIENT_MS = 30_000;
/** The controller serves 64 connections in all; page renders may not take them from browsers and workers. */
const AT_ONCE = 16;

const slot = shares(AT_ONCE);

interface Caller {
  session: string | undefined;
  address: string | null | undefined;
}

async function caller(): Promise<Caller> {
  const [jar, incoming] = await Promise.all([cookies(), headers()]);
  return { session: jar.get(SESSION)?.value, address: clientAddress(incoming) };
}

/** `forward` names the header that tells the receiver which browser this is for. */
async function send<T>(url: string, forward: string | undefined, by?: Caller, patience = TIMEOUT_MS): Promise<Loaded<T>> {
  const { session, address } = by ?? (await caller());
  try {
    return await slot(session ?? "", async () => {
      // Not `AbortSignal.timeout`: its timer runs on after the answer, and holds the whole page render until it ends.
      const stop = new AbortController();
      const timer = setTimeout(() => stop.abort(), patience);
      try {
        const response = await fetch(url, {
          // Personal data: never in a shared cache.
          cache: "no-store",
          redirect: "error",
          signal: stop.signal,
          headers: {
            accept: "application/json",
            ...(session ? { cookie: `${SESSION}=${session}` } : null),
            ...(forward && address ? { [forward]: address } : null),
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

/**
 * `read` for a file that is still being written: by then Next.js no longer knows whose request it is. One read that
 * fails cuts the whole file off, so each has longer, and what the controller did not refuse is asked for once more.
 */
export async function reader(): Promise<typeof read> {
  const by = await caller();
  return async <T>(path: string) => {
    const ask = () => send<T>(CONTROLLER + path, "x-forwarded-for", by, PATIENT_MS);
    const first = await ask();
    return first.ok || (first.error.status > 0 && first.error.status < 500) ? first : ask();
  };
}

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
