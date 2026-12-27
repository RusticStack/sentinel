"use client";
import { Fragment, type RefObject } from "react";
import { DropdownMenu, DropdownMenuContent, DropdownMenuGroup, DropdownMenuItem, DropdownMenuLabel, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuSeparator, DropdownMenuShortcut } from "./dropdown-menu";
import { Link } from "./link";
import type { MenuEntry } from "./menu-button";

export default function MenuButtonPopup({
  open,
  onOpenChange,
  button,
  items,
  align,
  side,
  className,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  button: RefObject<HTMLButtonElement | null>;
  items: MenuEntry[];
  align: "start" | "center" | "end";
  side: "top" | "bottom";
  className?: string;
}) {
  return (
    <DropdownMenu open={open} onOpenChange={(next) => onOpenChange(next)}>
      <DropdownMenuContent anchor={button.current} finalFocus={() => button.current} align={align} side={side} className={className} aria-label={button.current?.getAttribute("aria-label") ?? button.current?.textContent ?? undefined}>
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
        {item.options.map(({ value, label, icon, hint }) => (
          <DropdownMenuRadioItem key={value} value={value} label={label}>
            {icon}
            <span className="min-w-0 truncate">{label}</span>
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
