"use client";
import * as Menu from "@ui-sdk/react/menu";
import type { ComponentProps, ReactNode } from "react";
import { cn } from "@/lib/utils";
import { CheckIcon, ChevronRightIcon } from "./icons";

const SURFACE =
  "max-h-(--available-height) w-max max-w-80 min-w-44 overflow-x-hidden overflow-y-auto rounded-lg border-0 bg-popover p-1 text-sm text-popover-foreground shadow-overlay outline-none transition-opacity duration-100 data-ending-style:opacity-0 data-starting-style:opacity-0";
const ITEM =
  "relative flex min-h-8 cursor-default items-center gap-2 rounded-md px-2 py-1 outline-none select-none data-disabled:opacity-50 data-highlighted:bg-secondary pointer-coarse:min-h-10";
const CHOICE = `${ITEM} pr-8`;

export const DropdownMenu = Menu.Menu;
export const DropdownMenuTrigger = Menu.MenuTrigger;
export const DropdownMenuGroup = Menu.MenuGroup;
export const DropdownMenuRadioGroup = Menu.MenuRadioGroup;
export const DropdownMenuSub = Menu.MenuSub;

export function DropdownMenuContent({ align = "start", sideOffset = 4, className, ...props }: ComponentProps<typeof Menu.MenuContent>) {
  return <Menu.MenuContent align={align} sideOffset={sideOffset} className={cn(SURFACE, className as string)} {...props} />;
}

export function DropdownMenuLabel({ className, ...props }: ComponentProps<typeof Menu.MenuGroupLabel>) {
  return <Menu.MenuGroupLabel className={cn("px-2 py-1 text-xs text-muted-foreground", className as string)} {...props} />;
}

export function DropdownMenuItem({ danger, className, ...props }: ComponentProps<typeof Menu.MenuItem> & { danger?: boolean }) {
  return <Menu.MenuItem className={cn(ITEM, danger ? "text-fail" : "", className as string)} {...props} />;
}

const Chosen = () => (
  <span className="absolute right-2">
    <Menu.MenuItemIndicator>
      <CheckIcon />
    </Menu.MenuItemIndicator>
  </span>
);

export function DropdownMenuCheckboxItem({ className, children, ...props }: Omit<ComponentProps<typeof Menu.MenuCheckboxItem>, "children"> & { children: ReactNode }) {
  return (
    <Menu.MenuCheckboxItem className={cn(CHOICE, className as string)} {...props}>
      {children}
      <Chosen />
    </Menu.MenuCheckboxItem>
  );
}

export function DropdownMenuRadioItem({ className, children, ...props }: Omit<ComponentProps<typeof Menu.MenuRadioItem>, "children"> & { children: ReactNode }) {
  return (
    <Menu.MenuRadioItem className={cn(CHOICE, className as string)} {...props}>
      {children}
      <Chosen />
    </Menu.MenuRadioItem>
  );
}

export function DropdownMenuSubTrigger({ className, children, ...props }: Omit<ComponentProps<typeof Menu.MenuSubTrigger>, "children"> & { children: ReactNode }) {
  return (
    <Menu.MenuSubTrigger className={cn(ITEM, "data-open:bg-secondary", className as string)} {...props}>
      {children}
      <ChevronRightIcon className="ml-auto size-4 text-muted-foreground" />
    </Menu.MenuSubTrigger>
  );
}

export function DropdownMenuSubContent({ align = "start", alignOffset = -4, side = "end", className, ...props }: ComponentProps<typeof Menu.MenuSubContent>) {
  return <Menu.MenuSubContent align={align} alignOffset={alignOffset} side={side} className={cn(SURFACE, className as string)} {...props} />;
}

export const DropdownMenuSeparator = () => <Menu.MenuSeparator className="-mx-1 my-1 h-px bg-border" />;

/** What stands at the end of an item: its key, or a second fact. */
export const DropdownMenuShortcut = ({ children }: { children: ReactNode }) => <span className="ml-auto pl-4 text-xs text-faint">{children}</span>;
