"use client";
import { useSyncExternalStore } from "react";
import { StateMark } from "./state";

interface Toast {
  id: number;
  kind: "done" | "failed";
  text: string;
}

let toasts: Toast[] = [];
let spoken = "";
let ids = 0;
const listeners = new Set<() => void>();
const NOTHING: Toast[] = [];

function change(next: Toast[]) {
  toasts = next;
  for (const listener of listeners) listener();
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}

const dismiss = (id: number) => change(toasts.filter((toast) => toast.id !== id));

/** Reports the end of something the person started. A failure stays until it is dismissed. */
export function toast(kind: Toast["kind"], text: string) {
  const id = ++ids;
  change([...toasts.slice(-3), { id, kind, text }]);
  if (kind === "done") setTimeout(dismiss, 6000, id);
}

/** Says one sentence to assistive technology without showing anything. */
export function say(text: string) {
  // A repeated sentence is not a change, and an unchanged region stays silent.
  spoken = text === spoken ? `${text}\u00a0` : text;
  for (const listener of listeners) listener();
}

export function Toaster() {
  const shown = useSyncExternalStore(subscribe, () => toasts, () => NOTHING);
  const sentence = useSyncExternalStore(subscribe, () => spoken, () => "");
  return (
    <>
      <p role="status" className="sr-only">
        {sentence}
      </p>
      <div role="status" className="pointer-events-none fixed inset-x-4 bottom-4 z-20 flex flex-col items-end gap-2">
        {shown.map(({ id, kind, text }) => (
          <div key={id} className="pointer-events-auto flex max-w-md items-start gap-2 rounded-panel border border-edge bg-ground py-2 pr-2 pl-3 shadow-lg">
            <StateMark state={kind === "done" ? "passed" : "failed"} className="mt-1 size-4" />
            <p className="min-w-0 py-0.5 break-words">{text}</p>
            <button type="button" className="rounded-control px-2 py-0.5 text-quiet underline hover:text-ink" onClick={() => dismiss(id)}>
              Dismiss
            </button>
          </div>
        ))}
      </div>
    </>
  );
}
