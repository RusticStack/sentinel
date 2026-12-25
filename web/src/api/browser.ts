import { type Fault, faultOf, type Loaded, loaded, UNREACHABLE } from "./loaded.ts";
import type { Me } from "./types.ts";

/** A read straight from the controller (or an aggregate) on this origin. Aborting rejects; every failure resolves. */
export async function get<T>(path: string, signal?: AbortSignal): Promise<Loaded<T>> {
  return request<T>(path, { signal });
}

const send = <T>(method: string, path: string, body: unknown, headers?: Record<string, string>) =>
  request<T>(path, { method, headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });

/** A change that needs no session: signing in or up, confirming an address, first-run setup. */
export const postPublic = <T>(path: string, body: unknown) => send<T>("POST", path, body);

export const signIn = (username: string, password: string) => postPublic<{ user: string }>("/api/v1/login", { username, password });

/** The session's CSRF secret, asked for with the first change and kept only as long as this page. */
let secret: string | null = null;

async function readSecret(): Promise<Loaded<string>> {
  const me = await get<Me>("/api/v1/me");
  if (!me.ok) return me;
  if (me.value.csrf) return loaded((secret = me.value.csrf));
  return { ok: false, error: { status: 403, code: "forbidden", message: "this session is from before an update. Sign in again" } };
}

/** Changes, made with the session's CSRF secret whichever page the person signed in on. */
export const post = <T>(path: string, body: unknown = {}) => change<T>("POST", path, body);
export const remove = <T>(path: string, body?: unknown) => change<T>("DELETE", path, body);

async function change<T>(method: string, path: string, body: unknown): Promise<Loaded<T>> {
  const known = secret;
  const token = known === null ? await readSecret() : loaded(known);
  if (!token.ok) return token;
  const result = await send<T>(method, path, body, { "x-sentinel-csrf": token.value });
  if (result.ok || result.error.status !== 403 || known === null) return result;
  // Another tab may have signed in anew since. The refusal stands unless that changed the secret.
  const fresh = await readSecret();
  return fresh.ok && fresh.value !== known ? send<T>(method, path, body, { "x-sentinel-csrf": fresh.value }) : result;
}

async function request<T>(path: string, init: RequestInit): Promise<Loaded<T>> {
  try {
    const response = await fetch(path, { ...init, credentials: "same-origin", cache: "no-store" });
    if (!response.ok) return { ok: false, error: await faultOf(response) };
    return loaded((await response.json()) as T);
  } catch (error) {
    if (init.signal?.aborted) throw error;
    return { ok: false, error: UNREACHABLE };
  }
}

/** What to tell the person about a failed change; most controller messages already say it. */
export function explain(fault: Fault): string {
  if (fault.status === 401) return "Your session has ended. Sign in again, then repeat this.";
  if (fault.details?.reason === "wrong_origin") return "The controller expects this page at another address. Open Sentinel at the public_url of its configuration.";
  if (fault.status === 403) return `You may not do this: ${fault.message}.`;
  if (fault.status === 429) return "The controller is busy. Wait a few seconds, then try again.";
  return fault.message;
}
