import type { ApiErrorBody } from "./types.ts";

/** A read that may have failed. A failure is a value the page must show, so it can never pass for "nothing here". */
export type Loaded<T> = { ok: true; value: T } | { ok: false; error: Fault };

export interface Fault {
  /** The controller's HTTP status; 0 when it could not be reached at all. */
  status: number;
  code: string;
  message: string;
  /** The controller's own wish for when to ask again. */
  retry_after_ms?: number;
  /** What else the controller said about the refusal. */
  details?: ApiErrorBody["details"];
}

export const loaded = <T>(value: T): Loaded<T> => ({ ok: true, value });

export const UNREACHABLE: Fault = {
  status: 0,
  code: "unreachable",
  message: "The controller did not answer. Check that it is running, then try again.",
};

/** Reads the controller's error body, which a proxy in between may have replaced with something else. */
export async function faultOf(response: Response): Promise<Fault> {
  try {
    const body = await response.json();
    if (typeof body?.code === "string" && typeof body?.message === "string") {
      const wait = body.details?.retry_after_ms;
      return {
        status: response.status,
        code: body.code,
        message: body.message,
        ...(typeof wait === "number" ? { retry_after_ms: wait } : null),
        ...(body.details ? { details: body.details } : null),
      };
    }
  } catch {
    // Not the controller's JSON: the status is all there is.
  }
  return { status: response.status, code: "unexpected", message: `The server answered with status ${response.status}.` };
}
