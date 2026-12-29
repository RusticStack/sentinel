"use client";
import { useRouter } from "next/navigation";
import { useCallback, useRef, useState } from "react";
import { type Change, change, explain } from "@/api/browser";
import type { Fault, Loaded } from "@/api/loaded";
import { withStepUp } from "./step-up";
import { sentence } from "@/components/page/load";
import { toast } from "./messages";

/** Changes sent at once. */
const AT_ONCE = 4;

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
  /**
   * The same for many: each of `all` is what is sent for one thing, in that order. The first goes alone, so that a
   * step-up is asked for once. It ends at the first refusal; what was made by then stays made.
   */
  const sendEach = useCallback(
    async (key: string, all: { path: string; options: Change; /** A conflict is no refusal: what is there stays. */ keeps?: boolean }[][]): Promise<{ made: number; fault: Fault | null }> => {
      if (running.current) return { made: 0, fault: { status: 0, code: "declined", message: "Another change is still running." } };
      running.current = true;
      setBusy(key);
      let made = 0;
      let fault: Fault | null = null;
      const one = async (steps: (typeof all)[number]) => {
        for (const { path, options, keeps } of steps) {
          const result = await withStepUp(() => change(path, options));
          if (!result.ok && !(keeps && result.error.status === 409)) return void (fault ??= result.error);
        }
        made++;
      };
      const waiting = [...all];
      const first = waiting.shift();
      if (first) await one(first);
      await Promise.all(
        Array.from({ length: AT_ONCE }, async () => {
          for (let next = waiting.shift(); next && !fault; next = waiting.shift()) await one(next);
        }),
      );
      running.current = false;
      setBusy(null);
      if (made) router.refresh();
      return { made, fault };
    },
    [router],
  );
  return { busy, send, press, sendEach };
}
