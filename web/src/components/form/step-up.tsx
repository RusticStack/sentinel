"use client";
import { lazy, Suspense, useSyncExternalStore } from "react";
import type { Loaded } from "@/api/loaded";

/** Asked for by a few changes on a few pages, so it is fetched with the first of them. */
const StepUpDialog = lazy(() => import("./step-up-dialog"));

let asked: { answer: Promise<boolean>; settle: (confirmed: boolean) => void } | null = null;
const listeners = new Set<() => void>();

function set(next: typeof asked) {
  asked = next;
  for (const listener of listeners) listener();
}

function ask(): Promise<boolean> {
  if (!asked) {
    let settle!: (confirmed: boolean) => void;
    const answer = new Promise<boolean>((resolve) => (settle = resolve));
    set({ answer, settle });
  }
  return asked!.answer;
}

/**
 * Makes a change that the controller may refuse for want of a recent proof of who is asking. It asks the person for
 * the proof then, and makes the change once more. Whoever declines gets an ordinary refusal to show.
 */
export async function withStepUp<T>(change: () => Promise<Loaded<T>>): Promise<Loaded<T>> {
  const first = await change();
  if (first.ok || !first.error.details?.step_up) return first;
  if (await ask()) return change();
  return { ok: false, error: { status: 0, code: "declined", message: "Nothing was changed, because you did not confirm that it is you." } };
}

/** Where the question appears. The signed-in layout has it once, for every page. */
export function StepUp() {
  const open = useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => void listeners.delete(listener);
    },
    () => asked,
    () => null,
  );
  if (!open) return null;
  return (
    <Suspense fallback={null}>
      <StepUpDialog
        onDone={(confirmed) => {
          set(null);
          open.settle(confirmed);
        }}
      />
    </Suspense>
  );
}
