"use client";
import { useRouter } from "next/navigation";
import { useCallback, useRef, useState } from "react";
import { type Change, change, explain } from "@/api/browser";
import type { Fault, Loaded } from "@/api/loaded";
import { withStepUp } from "./step-up";
import { sentence } from "@/components/page/load";
import { toast } from "./messages";

/** What to report once a change is made, and how to take it back where that is possible. */
export type Done = string | { text: string; undo: () => void };

export const why = (fault: Fault) => sentence(explain(fault));

/**
 * Changes made from a page the server rendered: one at a time, with the step-up when the controller asks for it, and
 * the page read again afterwards. `busy` is the `key` of the one that runs.
 */
export function useChange() {
  const router = useRouter();
  const [busy, setBusy] = useState<string | null>(null);
  const running = useRef(false);

  /** For a form or a dialog, which shows a refusal in its own place. `done` is what to report. */
  const send = useCallback(
    async <T>(key: string, path: string, options: Change, done?: Done): Promise<Loaded<T>> => {
      if (running.current) return { ok: false, error: { status: 0, code: "declined", message: "Another change is still running." } };
      running.current = true;
      setBusy(key);
      const result = await withStepUp(() => change<T>(path, options));
      running.current = false;
      setBusy(null);
      if (result.ok) {
        if (typeof done === "string") toast("done", done);
        else if (done) toast("done", done.text, done.undo);
        router.refresh();
      }
      return result;
    },
    [router],
  );

  /** For a single button: a refusal is reported beside the page, after `undone`, which says what did not happen. */
  const press = useCallback(
    async (key: string, path: string, options: Change, done: Done, undone: string) => {
      const result = await send(key, path, options, done);
      if (!result.ok) toast("failed", `${undone} ${why(result.error)}`);
      return result.ok;
    },
    [send],
  );
  return { busy, send, press };
}
