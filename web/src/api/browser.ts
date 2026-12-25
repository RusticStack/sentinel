import { type Fault, faultOf, type Loaded, loaded, UNREACHABLE } from "./loaded.ts";

/** The controller's own GitHub sign-in page writes this key too, so the name is a contract. */
const CSRF = "sentinel-csrf";

export const keepCsrf = (token: string) => localStorage.setItem(CSRF, token);

/** A read straight from the controller (or an aggregate) on this origin. Aborting rejects; every failure resolves. */
export async function get<T>(path: string, signal?: AbortSignal): Promise<Loaded<T>> {
  return request<T>(path, { signal });
}

/** A change, which the controller accepts only with this browser's CSRF token. */
export async function post<T>(path: string, body: unknown = {}): Promise<Loaded<T>> {
  let token = "";
  try {
    token = localStorage.getItem(CSRF) ?? "";
  } catch {
    // Storage is off: the controller refuses the change and the refusal is shown.
  }
  return request<T>(path, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token ? { "x-sentinel-csrf": token } : null) },
    body: JSON.stringify(body),
  });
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
  if (fault.status === 403) return `You may not do this: ${fault.message}.`;
  if (fault.status === 429) return "The controller is busy. Wait a few seconds, then try again.";
  return fault.message;
}
