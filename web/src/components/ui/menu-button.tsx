"use client";
import type { Route } from "next";
import { type ComponentProps, lazy, type ReactNode, Suspense, useRef, useState } from "react";

export type MenuEntry =
  | "separator"
  | { heading: ReactNode }
  | {
      label: string;
      icon?: ReactNode;
      /** At the end: its key, or a second fact. */
      hint?: ReactNode;
      href?: Route;
      /** A promise keeps the menu open and the item busy until it settles. */
      onSelect?: () => unknown;
      danger?: boolean;
      disabled?: boolean;
    }
  | { choice: string; value: string; options: { value: string; label: string; icon?: ReactNode; hint?: ReactNode; /** A sentence under the label. */ about?: string }[]; onChange: (value: string) => void; /** The menu goes once one is taken. */ closes?: boolean };

const load = () => import("./menu-button-popup");
const Popup = lazy(load);
/** For whoever has nothing else to do: the first menu then opens at once. */
export const fetchMenu = () => void load();

/**
 * A button that opens a menu. The menu's script is fetched when somebody comes near the first of them, so a hundred
 * rows with one each cost a hundred plain buttons. `className` is the button's: `buttonVariants(…)`.
 */
export function MenuButton({
  items,
  align = "end",
  side = "bottom",
  menuLabel,
  menuClassName,
  children,
  ...props
}: Omit<ComponentProps<"button">, "type" | "onClick"> & { items: MenuEntry[] | (() => MenuEntry[]); align?: "start" | "center" | "end"; side?: "top" | "bottom"; /** Names the menu where the button's own name does not. */ menuLabel?: string; menuClassName?: string; children: ReactNode }) {
  const button = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);
  /** Stays once it was opened, so that it can fade out. */
  const [used, setUsed] = useState(false);
  const [focus, setFocus] = useState<"first" | "last" | "popup">("popup");
  const show = (on: typeof focus) => {
    setFocus(on);
    setUsed(true);
    setOpen(true);
  };
  return (
    <>
      <button
        ref={button}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        onPointerEnter={fetchMenu}
        onFocus={fetchMenu}
        onClick={(event) => show(event.detail ? "popup" : "first")}
        onKeyDown={(event) => {
          if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
          event.preventDefault();
          show(event.key === "ArrowUp" ? "last" : "first");
        }}
        {...props}
      >
        {children}
      </button>
      {used ? (
        <Suspense fallback={null}>
          <Popup open={open} focus={focus} label={menuLabel ?? props["aria-label"]} onOpenChange={setOpen} button={button} items={typeof items === "function" ? items() : items} align={align} side={side} className={menuClassName} />
        </Suspense>
      ) : null}
    </>
  );
}
