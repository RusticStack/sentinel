"use client";
import { useRef } from "react";
import { useShortcut } from "@/components/shell/keys";

const ROW = ":is(tr, li):has([data-opens])";

/** J and K move the focus through the `RowLink`s inside, in the order they are shown in. `one`: what a row is, "worker". */
export function useRowKeys(one: string) {
  const list = useRef<HTMLDivElement>(null);
  function move(by: number) {
    const links = [...(list.current?.querySelectorAll<HTMLElement>("[data-opens]") ?? [])];
    const from = document.activeElement?.closest(ROW)?.querySelector<HTMLElement>("[data-opens]");
    const next = links[Math.min(links.length - 1, Math.max(0, from ? links.indexOf(from) + by : 0))];
    next?.focus({ preventScroll: true });
    next?.closest(ROW)?.scrollIntoView({ block: "nearest" });
  }
  useShortcut("j", `Next ${one}`, () => move(1), { action: false });
  useShortcut("k", `Previous ${one}`, () => move(-1), { action: false });
  return list;
}
