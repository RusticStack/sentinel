"use client";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { lazy, type ReactNode, Suspense, useEffect, useRef, useState } from "react";
import { fetchMenu } from "@/components/ui/menu-button";
import { correct } from "@/lib/clock";
import { type Place } from "@/lib/nav";
import { going, Going } from "./going";
import { useKeys } from "./keys";
import { type Layer, show, useShown } from "./open";
import { toggleSidebar } from "./toggle";

const load = {
  palette: () => import("@/components/palette/palette"),
  help: () => import("./help"),
  menu: () => import("./phone-menu"),
  tips: () => import("./tips"),
};
const Palette = lazy(load.palette);
const Help = lazy(load.help);
const PhoneMenu = lazy(load.menu);
const Tips = lazy(load.tips);

/** Everything of the shell that is not there until somebody asks for it, and the keys that ask. */
export function Host({ serverMs, places, mac, tenant, slugs, children }: { serverMs: number; places: Place[]; mac: boolean; /** The one organization of several that the pages are about. */ tenant: string | null; /** The organizations they are about. */ slugs: string[]; /** The sidebar, for the sheet. */ children: ReactNode }) {
  // Before anything reads the clock.
  useState(() => correct(serverMs));
  const router = useRouter();
  const shown = useShown();
  const [used, setUsed] = useState<Record<Layer, boolean>>({ palette: false, help: false, menu: false });
  if (shown && !used[shown]) setUsed({ ...used, [shown]: true });

  const at = `${usePathname()}?${useSearchParams()}`;
  // A layer belongs to the page it was opened on.
  useEffect(() => () => show(null), [at]);

  useKeys({
    go: (key) => {
      const place = places.find((each) => each.key === key);
      if (!place) return false;
      going();
      router.push(place.href);
      return true;
    },
    palette: () => show(shown === "palette" ? null : "palette"),
    help: () => show("help"),
    sidebar: toggleSidebar,
  });

  // The browser keeps them, so this is once per version and never in the way of a page.
  useEffect(() => {
    const fetchAll = () => {
      void load.palette();
      void load.menu();
      fetchMenu();
    };
    if (typeof requestIdleCallback === "function") {
      const idle = requestIdleCallback(fetchAll, { timeout: 5000 });
      return () => cancelIdleCallback(idle);
    }
    const timer = setTimeout(fetchAll, 2000);
    return () => clearTimeout(timer);
  }, []);

  const close = () => show(null);
  return (
    <>
      <Going />
      <Hints />
      <Suspense fallback={null}>{used.palette ? <Palette open={shown === "palette"} onClose={close} places={places} tenant={tenant} slugs={slugs} /> : null}</Suspense>
      <Suspense fallback={null}>{used.help ? <Help open={shown === "help"} onClose={close} places={places} mac={mac} /> : null}</Suspense>
      <Suspense fallback={null}>
        {used.menu ? (
          <PhoneMenu open={shown === "menu"} onClose={close}>
            {children}
          </PhoneMenu>
        ) : null}
      </Suspense>
    </>
  );
}

const REST_MS = 400;

/** Shows what `data-tip` on a control says, once the pointer rests on it or the keyboard reaches it. In the sidebar only while its words are away. */
function Hints() {
  const [at, setAt] = useState<HTMLElement | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => {
    let over: HTMLElement | null = null;
    const look = (target: EventTarget | null, delay: number) => {
      const control = target instanceof Element ? target.closest<HTMLElement>("[data-tip]") : null;
      if (control === over) return;
      over = control;
      clearTimeout(timer.current);
      setAt(null);
      // The sidebar's own, and the same ones in the sheet, only where their words are away.
      const sidebar = control?.closest<HTMLElement>("[data-tips=rail]");
      if (!control || (sidebar && sidebar.offsetWidth > 64)) return;
      timer.current = setTimeout(setAt, delay, control);
    };
    const enter = (event: PointerEvent) => event.pointerType === "mouse" && look(event.target, REST_MS);
    const focus = (event: FocusEvent) => look(event.target instanceof Element && event.target.matches(":focus-visible") ? event.target : null, 0);
    const leave = () => {
      clearTimeout(timer.current);
      setAt(null);
    };
    document.addEventListener("pointerover", enter);
    document.addEventListener("focusin", focus);
    document.addEventListener("focusout", leave);
    document.addEventListener("pointerdown", leave);
    return () => {
      clearTimeout(timer.current);
      document.removeEventListener("pointerover", enter);
      document.removeEventListener("focusin", focus);
      document.removeEventListener("focusout", leave);
      document.removeEventListener("pointerdown", leave);
    };
  }, []);
  return at ? (
    <Suspense fallback={null}>
      <Tips at={at} onClose={() => setAt(null)} />
    </Suspense>
  ) : null;
}
