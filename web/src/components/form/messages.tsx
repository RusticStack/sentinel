"use client";
import { useEffect, useRef, useSyncExternalStore } from "react";
import { Button } from "@/components/ui/button";
import { CircleCheckIcon, OctagonXIcon, XIcon } from "@/components/ui/icons";

/* Not UI SDK's toast: that is 33 kB of script for what stands here, and 11 kB beside its menu and dialog. */

interface Message {
  id: number;
  kind: "done" | "failed";
  text: string;
  undo?: () => void;
}

const LASTS_MS = 6000;
const NOTHING: Message[] = [];
let messages = NOTHING;
let spoken = "";
let ids = 0;
let timer: ReturnType<typeof setTimeout> | undefined;
const listeners = new Set<() => void>();

const tell = () => {
  for (const listener of listeners) listener();
};
function set(next: Message[]) {
  messages = next;
  tell();
}
function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}
const dismiss = (id: number) => set(messages.filter((message) => message.id !== id));

/** One clock for all: they leave together, `LASTS_MS` after the last one came or was read. */
function leaveLater() {
  clearTimeout(timer);
  timer = setTimeout(() => set(messages.filter(({ kind }) => kind === "failed")), LASTS_MS);
}

/** Reports the end of something the person started, and offers to take it back. A failure stays until it is dismissed. */
export function toast(kind: Message["kind"], text: string, undo?: () => void) {
  set([...messages.slice(-2), { id: ++ids, kind, text, undo }]);
  leaveLater();
}

/** Says one sentence to assistive technology without showing anything. */
export function say(text: string) {
  // A repeated sentence is not a change, and an unchanged region stays silent.
  spoken = text === spoken ? `${text}\u00a0` : text;
  tell();
}

/**
 * Where they appear. The signed-in layout has it once, for every page. It lies in the top layer, above any dialog: an
 * offer to undo what was done in one has to be within reach there, and pressing it leaves the dialog open.
 */
export function Messages() {
  const shown = useSyncExternalStore(subscribe, () => messages, () => NOTHING);
  const sentence = useSyncExternalStore(subscribe, () => spoken, () => "");
  const region = useRef<HTMLDivElement>(null);
  const any = shown.length > 0;
  // Shown while it is empty too: a region that comes with its first message is not read out.
  useEffect(() => region.current?.showPopover(), []);
  useEffect(() => {
    const element = region.current;
    if (!any || !element) return;
    // Shown again, it lies above a dialog that opened after it. The layer keeps it above the later ones.
    element.hidePopover();
    element.showPopover();
    let left = false;
    let release: (() => void) | undefined;
    void import("./above").then(({ bindPersistentLayer }) => {
      if (!left) release = bindPersistentLayer(element);
    });
    return () => {
      left = true;
      release?.();
    };
  }, [any]);
  return (
    <>
      <p role="status" className="sr-only">
        {sentence}
      </p>
      <div ref={region} popover="manual" data-messages role="status" className="pointer-events-none fixed inset-auto right-4 bottom-4 flex w-[min(24rem,calc(100vw-2rem))] flex-col gap-2 overflow-visible bg-transparent text-inherit" onPointerEnter={() => clearTimeout(timer)} onPointerLeave={leaveLater} onFocus={() => clearTimeout(timer)} onBlur={leaveLater}>
        {shown.map(({ id, kind, text, undo }) => (
          <div key={id} className="arrive pointer-events-auto flex items-start gap-2.5 rounded-lg bg-popover p-3 text-popover-foreground shadow-overlay">
            {kind === "done" ? <CircleCheckIcon className="mt-0.5 size-4 shrink-0 text-pass" /> : <OctagonXIcon className="mt-0.5 size-4 shrink-0 text-fail" />}
            <p className="min-w-0 flex-1 break-words">{text}</p>
            {undo ? (
              <Button
                size="sm"
                className="-my-1"
                onClick={() => {
                  dismiss(id);
                  undo();
                }}
              >
                Undo
              </Button>
            ) : null}
            <Button variant="ghost" size="icon-sm" className="-my-1 -mr-1" aria-label="Dismiss" onClick={() => dismiss(id)}>
              <XIcon />
            </Button>
          </div>
        ))}
      </div>
    </>
  );
}
