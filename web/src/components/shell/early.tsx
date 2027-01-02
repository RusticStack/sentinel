"use client";
import { useEffect, useLayoutEffect, useRef, useState } from "react";

/**
 * What somebody does to a page that is drawn but that React has not taken over yet, which on a slow device takes
 * seconds. React hears none of it: a press does nothing, a choice is shown and not saved, and a form is sent by the
 * browser, with what was typed in the address. So it is kept from the first byte of the page on, and done once the page
 * can do it.
 *
 * A link works without a script and is left alone, and so is what a control shows of itself. Keys are kept as
 * `useKeys` takes them; the others scroll, or move the focus.
 */
const KEEP = `(()=>{
const all=[],own=new AbortController,keys=new AbortController,on=(type,hear,{signal}=own)=>addEventListener(type,hear,{capture:true,signal}),
keep=e=>{e.preventDefault();e.stopImmediatePropagation();all.push(e)},
field=e=>e.target.closest?.("label,select,textarea,summary,input:not([type=submit],[type=button],[type=reset])");
on("click",e=>{if(field(e))e.stopImmediatePropagation();else if(!e.target.closest?.("a[href]"))keep(e)});
on("submit",keep);
for(const type of["input","change"])on(type,e=>{e.stopImmediatePropagation();all.push(e)});
on("keydown",e=>{const k=e.ctrlKey||e.metaKey;if(!e.altKey&&!field(e)&&(k?e.key.toLowerCase()=="k"&&!e.shiftKey:e.key.length==1&&e.key!=" "))keep(e)},keys);
self.__early=end=>{own.abort();if(end)keys.abort();return all.splice(0)}
})()`;

type Control = HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement;

/** What is to be done, in its order. Of several presses of one thing the last one counts: it was pressed again because nothing happened. */
function again(events: Event[]): (() => void)[] {
  const last = new Map<unknown, () => void>();
  for (const event of events) {
    const target = event.target as HTMLElement;
    // A key can be meant twice.
    const one = event instanceof KeyboardEvent ? event : (target.closest("button") ?? target);
    last.delete(one);
    last.set(one, deed(event, target));
  }
  return [...last.values()];
}

function deed(event: Event, target: HTMLElement): () => void {
  if (event instanceof KeyboardEvent) return () => target.dispatchEvent(new KeyboardEvent(event.type, event));
  // Its `detail` says whether a pointer made it.
  if (event instanceof MouseEvent) return () => target.dispatchEvent(new PointerEvent(event.type, event));
  if (event instanceof SubmitEvent) return () => (target as HTMLFormElement).requestSubmit(event.submitter);
  // What is drawn from here on can put another value into it.
  const { value, checked } = target as HTMLInputElement;
  return () => tell(target as Control, value, checked);
}

/** React hears only of a value that is another one than it knows, and takes over the one that it finds. */
function tell(control: Control, value: string, checked: boolean) {
  // React takes over the part of the page around it first, if it has not done that yet. Nothing listens for this event.
  control.dispatchEvent(new Event("touchcancel", { bubbles: true }));
  if (control instanceof HTMLInputElement && /^(checkbox|radio)$/.test(control.type)) {
    control.checked = !checked;
    return control.click();
  }
  if (!(control instanceof HTMLSelectElement) && (control as HTMLInputElement).type !== "file") {
    const [from, to] = [control.selectionStart, control.selectionEnd];
    control.value = value ? "" : "0";
    // Past the setter by which React follows what code writes.
    Object.getOwnPropertyDescriptor(Object.getPrototypeOf(control), "value")!.set!.call(control, value);
    // A number or an address has no such places.
    if (from !== null) control.setSelectionRange(from, to);
  } else if (control instanceof HTMLSelectElement) control.value = value;
  for (const type of ["input", "change"]) control.dispatchEvent(new Event(type, { bubbles: true }));
}

declare global {
  interface Window {
    /** Ends the keeping, of keys only with `end`, and gives what was kept since the last time. */
    __early?: (end?: boolean) => Event[];
  }
}

const useLayout = typeof window === "undefined" ? useEffect : useLayoutEffect;

export function Early({ nonce }: { nonce: string | undefined }) {
  // As for `StyleNonce`: a refresh would bring another one.
  const [first] = useState(nonce);
  const todo = useRef<(() => void)[]>([]);
  // In the moment from which on React hears everything itself.
  useLayout(() => {
    todo.current.push(...again(window.__early?.() ?? []));
  }, []);
  // The page begins to listen for keys in its effects, and what is done needs all of them: hence the timer.
  useEffect(() => {
    todo.current.push(...again(window.__early?.(true) ?? []));
    delete window.__early;
    // Each on its own: one can need what the last one has opened.
    const next = () => {
      todo.current.shift()?.();
      if (todo.current.length) setTimeout(next);
    };
    if (todo.current.length) setTimeout(next);
  }, []);
  return <script nonce={first} suppressHydrationWarning dangerouslySetInnerHTML={{ __html: KEEP }} />;
}
