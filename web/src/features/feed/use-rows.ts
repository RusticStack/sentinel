"use client";
import { useRouter } from "next/navigation";
import type { Route } from "next";
import { type MouseEvent, useRef } from "react";
import { going } from "@/components/shell/going";
import { useShortcut } from "@/components/shell/keys";

const wide = () => matchMedia("(width >= 80rem)").matches;

/**
 * A list with a panel beside it, whose rows carry `data-run`: a press or J and K select one and put it in the address,
 * and where there is no room for the panel a press opens it.
 */
export function useRows({ selected, choose, hrefOf, addressOf }: { /** The one the panel shows. */ selected: string | undefined; choose: (id: string) => void; hrefOf: (id: string) => Route; addressOf: (id: string) => Route }) {
  const router = useRouter();
  const list = useRef<HTMLDivElement>(null);

  function pick(id: string) {
    choose(id);
    history.replaceState(null, "", addressOf(id));
  }
  function move(by: number) {
    // In the order they are shown in, which is not the order of time.
    const shown = [...(list.current?.querySelectorAll<HTMLElement>("[data-run]") ?? [])];
    const from = document.activeElement?.closest<HTMLElement>("[data-run]") ?? (wide() ? shown.find((row) => row.dataset.run === selected) : undefined);
    const next = shown[Math.min(shown.length - 1, Math.max(0, from ? shown.indexOf(from) + by : 0))];
    if (!next) return;
    next.querySelector("a")?.focus({ preventScroll: true });
    next.scrollIntoView({ block: "nearest" });
    if (wide()) pick(next.dataset.run!);
  }
  useShortcut("j", "Next run", () => move(1), { action: false });
  useShortcut("k", "Previous run", () => move(-1), { action: false });
  useShortcut("ArrowDown", null, () => move(1));
  useShortcut("ArrowUp", null, () => move(-1));

  function press(event: MouseEvent) {
    const row = (event.target as Element).closest<HTMLElement>("[data-run]");
    // Links do what links do, and somebody who marks text wants the text.
    if (!row || (event.target as Element).closest("a, button") || getSelection()?.toString()) return;
    if (wide()) return pick(row.dataset.run!);
    going();
    router.push(hrefOf(row.dataset.run!));
  }
  return { list, press };
}
