"use client";
import { usePathname, useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";

let start: () => void = () => {};
/** For a page that code opens; a followed link is seen by itself. */
export const going = () => start();

const GIVE_UP_MS = 20_000;

/** A line along the top of the page from 300 ms after a click until the new page is there. The old one stays meanwhile. */
export function Going() {
  const at = `${usePathname()}?${useSearchParams()}`;
  const [from, setFrom] = useState<string | null>(null);
  useEffect(() => {
    start = () => setFrom(at);
    const follow = (event: MouseEvent) => {
      const link = (event.target as Element).closest?.("a[href]") as HTMLAnchorElement | null;
      if (!link || event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || link.target || link.hasAttribute("download") || link.origin !== location.origin) return;
      // The router has taken it over: the browser would show its own sign of loading.
      if (event.defaultPrevented && link.pathname + link.search !== location.pathname + location.search) setFrom(at);
    };
    addEventListener("click", follow);
    return () => removeEventListener("click", follow);
  }, [at]);
  useEffect(() => {
    if (from === null) return;
    const timer = setTimeout(() => setFrom(null), GIVE_UP_MS);
    return () => clearTimeout(timer);
  }, [from]);
  if (from !== at) return null;
  return (
    <div aria-hidden="true" className="fixed top-0 right-0 left-(--page-left) z-30 h-0.5 overflow-hidden md:top-2 md:right-(--page-right) md:rounded-t-lg">
      <div className="going h-full bg-live" />
    </div>
  );
}
