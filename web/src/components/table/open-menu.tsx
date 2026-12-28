"use client";
import { createMenuController } from "@ui-sdk/react/menu";
import { useEffect, useState } from "react";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuSeparator } from "@/components/ui/dropdown-menu";
import { Link } from "@/components/ui/link";
import type { MenuEntry, OpenAt } from "./row-menu";

interface OpenMenuProps {
  at: OpenAt;
  onClose: () => void;
  label: string;
  align?: "start" | "end";
  entries: MenuEntry[];
}

/** The menu of `RowMenu`, in a file of its own because it brings UI SDK's with it. */
export default function OpenMenu({ at, onClose, label, align = "start", entries }: OpenMenuProps) {
  const choices = entries.filter((entry) => entry.kind === "choice");
  const [menu] = useState(() => createMenuController());
  useEffect(() => {
    if (!at.open) return;
    // Its entries are known a frame after the menu itself, and only then can one of them take the focus.
    const frame = requestAnimationFrame(() => void menu.open({ anchor: at.anchor, focus: at.focus }));
    return () => cancelAnimationFrame(frame);
  }, [menu, at]);
  return (
    <DropdownMenu controller={menu} onOpenChange={(next) => next || onClose()}>
      <DropdownMenuContent align={align} finalFocus={() => at.anchor} aria-label={label}>
        {choices.length ? (
          <DropdownMenuRadioGroup aria-label={label} value={choices.find(({ chosen }) => chosen)?.label ?? ""} onValueChange={(value) => choices.find((choice) => choice.label === value)?.onSelect()}>
            {choices.map((choice) => (
              <DropdownMenuRadioItem key={choice.label} value={choice.label} label={choice.label} closeOnSelect className="items-start!">
                <span>
                  <span className="block">{choice.label}</span>
                  {choice.hint ? <span className="block text-xs text-muted-foreground">{choice.hint}</span> : null}
                </span>
              </DropdownMenuRadioItem>
            ))}
          </DropdownMenuRadioGroup>
        ) : null}
        {entries.map((entry, i) =>
          entry.kind === "line" ? (
            <DropdownMenuSeparator key={i} />
          ) : entry.kind === "link" ? (
            <DropdownMenuItem key={entry.label} render={<Link href={entry.href as "/"} />}>
              {entry.icon}
              {entry.label}
            </DropdownMenuItem>
          ) : entry.kind === "action" ? (
            <DropdownMenuItem key={entry.label} danger={entry.danger} onSelect={() => void entry.onSelect()}>
              {entry.icon}
              {entry.label}
            </DropdownMenuItem>
          ) : null,
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
