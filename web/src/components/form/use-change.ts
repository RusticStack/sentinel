"use client";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState, useTransition } from "react";
import { type Change, change, explain } from "@/api/browser";
import type { Fault, Loaded } from "@/api/loaded";
import { withStepUp } from "./step-up";
import { sentence } from "@/components/page/load";
import { toast } from "./messages";

/** What to report once a change is made, and how to take it back where that is possible. */
export type Done = string | { text: string; undo: () => void };

export const why = (fault: Fault) => sentence(explain(fault));

/** A report waits this long for the page to show what it says. */
const SHOWN_MS = 5000;

/**
 * Changes made from a page the server rendered: one at a time, with the step-up when the controller asks for it, and
 * the page read again afterwards. `busy` is the `key` of the one that runs. The report comes once the page shows the
 * change: whoever reads it goes on with the new page, and nothing moves or closes under them.
 */
export function useChange() {
  const router = useRouter();
  const [busy, setBusy] = useState<string | null>(null);
  const running = useRef(false);
  const [reading, read] = useTransition();
  const reports = useRef<(() => void)[]>([]);
  const report = useCallback(() => {
    for (const each of reports.current.splice(0)) each();
  }, []);
  useEffect(() => {
    if (!reading) report();
  }, [reading, report]);
  // A change can take away the row or the page that made it.
  useEffect(() => report, [report]);

  /** For a form or a dialog, which shows a refusal in its own place. `done` is what to report. */
  const send = useCallback(
    async <T>(key: string, path: string, options: Change, done?: Done | ((value: T) => Done)): Promise<Loaded<T>> => {
      if (running.current) return { ok: false, error: { status: 0, code: "declined", message: "Another change is still running." } };
      running.current = true;
      setBusy(key);
      const result = await withStepUp(() => change<T>(path, options));
      running.current = false;
      setBusy(null);
      if (result.ok) {
        const said = typeof done === "function" ? done(result.value) : done;
        if (said) {
          const say = () => (typeof said === "string" ? toast("done", said) : toast("done", said.text, said.undo));
          reports.current.push(say);
          setTimeout(() => reports.current.includes(say) && report(), SHOWN_MS);
        }
        read(() => router.refresh());
      }
      return result;
    },
    [router, report],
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
