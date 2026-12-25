"use client";
import { lazy, Suspense, useEffect, useState } from "react";
import type { Loaded } from "@/api/loaded";

const Dialog = lazy(() => import("./step-up-dialog"));

let ask: (() => Promise<boolean>) | null = null;

/**
 * Makes a change that may need the person to prove again that it is them. The controller decides when: it refuses with
 * `step_up`, the dialog asks for the proof, and the change is made once more.
 */
export async function withStepUp<T>(work: () => Promise<Loaded<T>>): Promise<Loaded<T>> {
  const first = await work();
  if (first.ok || !first.error.details?.step_up || !ask) return first;
  if (await ask()) return work();
  return { ok: false, error: { status: 403, code: "declined", message: "Nothing was changed, because you did not confirm that it is you." } };
}

/** The one place the dialog is shown, whatever asked for it. */
export function StepUp() {
  const [answer, setAnswer] = useState<((proved: boolean) => void) | null>(null);
  useEffect(() => {
    ask = () => new Promise((resolve) => setAnswer(() => resolve));
    return () => {
      ask = null;
    };
  }, []);
  return (
    <Suspense fallback={null}>
      {answer ? (
        <Dialog
          onClose={(proved) => {
            setAnswer(null);
            answer(proved);
          }}
        />
      ) : null}
    </Suspense>
  );
}
