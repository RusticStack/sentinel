"use client";
import { createMenuController } from "@ui-sdk/react/menu";
import { Fragment, type RefObject, useEffect, useState } from "react";
import { DropdownMenu, DropdownMenuContent, DropdownMenuGroup, DropdownMenuItem, DropdownMenuLabel, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuSeparator, DropdownMenuShortcut } from "./dropdown-menu";
import { Link } from "./link";
import type { MenuEntry } from "./menu-button";

export default function MenuButtonPopup({
  open,
  focus,
  onOpenChange,
  button,
  label,
  items,
  align,
  side,
  className,
}: {
  open: boolean;
  /** Where a key that opened it lands; `popup` for a pointer. */
  focus: "first" | "last" | "popup";
  onOpenChange: (open: boolean) => void;
  button: RefObject<HTMLButtonElement | null>;
  label: string | undefined;
  items: MenuEntry[];
  align: "start" | "center" | "end";
  side: "top" | "bottom";
  className?: string;
}) {
  // Not the `open` prop: without a trigger of its own the menu would open and leave the focus where it was.
  const [menu] = useState(() => createMenuController());
  useEffect(() => {
    if (open) void menu.open({ anchor: button.current!, focus });
    else menu.close();
  }, [open, focus, menu, button]);
  return (
    <DropdownMenu controller={menu} onOpenChange={(next) => onOpenChange(next)}>
      <DropdownMenuContent finalFocus={() => button.current} align={align} side={side} className={className} aria-label={label}>
        {items.map((item, at) => (
          <Fragment key={at}>{entry(item, () => onOpenChange(false))}</Fragment>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function entry(item: MenuEntry, close: () => void) {
  if (item === "separator") return <DropdownMenuSeparator />;
  if ("heading" in item) {
    return (
      <DropdownMenuGroup>
        <DropdownMenuLabel>{item.heading}</DropdownMenuLabel>
      </DropdownMenuGroup>
    );
  }
  if ("choice" in item) {
    return (
      <DropdownMenuRadioGroup
        value={item.value}
        onValueChange={(value) => {
          item.onChange(value as string);
          if (item.closes) close();
        }}
      >
        <DropdownMenuLabel>{item.choice}</DropdownMenuLabel>
        {item.options.map(({ value, label, icon, hint, about }) => (
          <DropdownMenuRadioItem key={value} value={value} label={label} className={about ? "items-start!" : undefined}>
            {icon}
            <span className={about ? "min-w-0" : "min-w-0 truncate"}>
              {label}
              {about ? <span className="block text-xs text-muted-foreground">{about}</span> : null}
            </span>
            {hint ? <DropdownMenuShortcut>{hint}</DropdownMenuShortcut> : null}
          </DropdownMenuRadioItem>
        ))}
      </DropdownMenuRadioGroup>
    );
  }
  const { label, icon, hint, href, onSelect, danger, disabled } = item;
  return (
    <DropdownMenuItem label={label} danger={danger} disabled={disabled} onSelect={onSelect as () => void} {...(href ? { render: <Link href={href} /> } : null)}>
      {icon}
      <span className="min-w-0 truncate">{label}</span>
      {hint ? <DropdownMenuShortcut>{hint}</DropdownMenuShortcut> : null}
    </DropdownMenuItem>
  );
}
