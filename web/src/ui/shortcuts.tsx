"use client";
import { useRouter } from "next/navigation";
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { placesFor } from "./nav";

const Help = lazy(() => import("./shortcuts-help"));
const OFF = "sentinel-shortcuts-off";

/** Keys a page takes for as long as it is shown; the help dialog lists them. */
const pageKeys = new Map<string, { label: string; run: () => void }>();

export function useShortcut(key: string, label: string, run: () => void) {
  const latest = useRef(run);
  useEffect(() => {
    latest.current = run;
  });
  useEffect(() => {
    pageKeys.set(key, { label, run: () => latest.current() });
    return () => void pageKeys.delete(key);
  }, [key, label]);
}

const typing = (target: EventTarget | null) =>
  target instanceof HTMLElement && (target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName));

/** Single-key shortcuts, with a switch to turn them off for people whose software types keys on its own. */
export function Shortcuts({ admin }: { admin: boolean }) {
  const router = useRouter();
  const [help, setHelp] = useState(false);
  const [off, setOff] = useState(false);

  useEffect(() => {
    try {
      setOff(localStorage.getItem(OFF) === "1");
    } catch {
      // Storage is off: shortcuts stay on for this page.
    }
  }, []);

  useEffect(() => {
    if (off) return;
    let going = 0;
    const press = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey || typing(event.target)) return;
      if (document.querySelector("dialog[open]")) return;
      const place = event.timeStamp - going < 1500 && placesFor(admin).find(({ key }) => key === event.key);
      going = event.key === "g" ? event.timeStamp : 0;
      if (place) router.push(place.href);
      else if (event.key === "?") setHelp(true);
      else if (pageKeys.has(event.key)) pageKeys.get(event.key)!.run();
      else return;
      event.preventDefault();
    };
    addEventListener("keydown", press);
    return () => removeEventListener("keydown", press);
  }, [admin, off, router]);

  return (
    <>
      <button type="button" className="control hidden border-transparent hover:bg-surface lg:inline-flex" aria-haspopup="dialog" onClick={() => setHelp(true)}>
        Shortcuts
      </button>
      <Suspense fallback={null}>
        {help ? (
          <Help
            keys={[...pageKeys].map(([key, { label }]) => [key, label])}
            admin={admin}
            on={!off}
            onChange={(on) => {
              setOff(!on);
              try {
                localStorage.setItem(OFF, on ? "0" : "1");
              } catch {
                // Storage is off: the choice holds until the page is left.
              }
            }}
            onClose={() => setHelp(false)}
          />
        ) : null}
      </Suspense>
    </>
  );
}
