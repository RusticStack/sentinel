"use client";
import { type ComponentProps, lazy, type ReactNode, Suspense, useState } from "react";
import type { Button } from "@/components/ui/button";

const load = () => import("./open-menu");
const OpenMenu = lazy(load);

export type MenuEntry =
  | { kind: "action"; label: string; icon?: ReactNode; danger?: boolean; onSelect: () => void }
  | { kind: "link"; label: string; icon?: ReactNode; href: string }
  | { kind: "choice"; label: string; hint?: string; chosen: boolean; onSelect: () => void }
  | { kind: "line" };

export interface OpenAt {
  key: string;
  anchor: HTMLElement;
  open: boolean;
  /** Keys arrive at an entry, a pointer at the menu itself. */
  focus: "first" | "last" | "popup";
}

/**
 * One menu for all rows of a table. A row has only a plain button; the menu's script comes when a pointer or the focus
 * reaches the first of them.
 */
export function useRowMenu() {
  const [at, setAt] = useState<OpenAt | null>(null);
  const openAt = (key: string, anchor: HTMLElement, focus: OpenAt["focus"]) => setAt({ key, anchor, open: true, focus });
  const trigger = (key: string): ComponentProps<typeof Button> => ({
    "aria-haspopup": "menu",
    "aria-expanded": at?.open && at.key === key ? true : false,
    onPointerEnter: () => void load(),
    onFocus: () => void load(),
    // A click without a count came from a key.
    onClick: (event) => openAt(key, event.currentTarget, event.detail ? "popup" : "first"),
    onKeyDown: (event) => {
      if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
      event.preventDefault();
      openAt(key, event.currentTarget, event.key === "ArrowUp" ? "last" : "first");
    },
  });
  return { at, trigger, close: () => setAt((was) => was && { ...was, open: false }) };
}

export function RowMenu({ menu: { at, close }, label, align, entries }: { menu: ReturnType<typeof useRowMenu>; label: string; align?: "start" | "end"; entries: MenuEntry[] }) {
  if (!at) return null;
  return (
    <Suspense fallback={null}>
      <OpenMenu key={at.key} at={at} onClose={close} label={label} align={align} entries={entries} />
    </Suspense>
  );
}
