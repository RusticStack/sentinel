"use client";
import * as Primitive from "@ui-sdk/react/select";
import type { ComponentProps, ReactNode } from "react";
import { cn } from "@/lib/utils";
import { CheckIcon, ChevronDownIcon } from "./icons";
import { fieldLook } from "./input";

/* For more than 30 entries or entries with two lines. Everything else is a `NativeSelect`, which costs no script. */

export const Select = Primitive.Select;
export const SelectGroup = Primitive.SelectGroup;
export const SelectValue = Primitive.SelectValue;

export function SelectTrigger({ className, children, ...props }: Omit<ComponentProps<typeof Primitive.SelectTrigger>, "children"> & { children: ReactNode }) {
  return (
    <Primitive.SelectTrigger className={cn(fieldLook, "flex h-8 items-center justify-between gap-2 px-2.5 text-left data-placeholder:text-faint pointer-coarse:h-10", className as string)} {...props}>
      <span className="min-w-0 truncate">{children}</span>
      <ChevronDownIcon className="size-4 text-muted-foreground" />
    </Primitive.SelectTrigger>
  );
}

export function SelectContent({ sideOffset = 4, className, ...props }: ComponentProps<typeof Primitive.SelectContent>) {
  return (
    <Primitive.SelectContent
      sideOffset={sideOffset}
      className={cn(
        "max-h-[min(24rem,var(--available-height))] w-max max-w-96 min-w-(--anchor-width) overflow-x-hidden overflow-y-auto rounded-lg border-0 bg-popover p-1 text-sm text-popover-foreground shadow-overlay outline-none transition-opacity duration-100 data-ending-style:opacity-0 data-starting-style:opacity-0",
        className as string,
      )}
      {...props}
    />
  );
}

export function SelectLabel({ className, ...props }: ComponentProps<typeof Primitive.SelectGroupLabel>) {
  return <Primitive.SelectGroupLabel className={cn("px-2 py-1 text-xs text-muted-foreground", className as string)} {...props} />;
}

/** Text only: give an entry with more in it a `label`. */
export function SelectItem({ className, children, ...props }: Omit<ComponentProps<typeof Primitive.SelectItem>, "children"> & { children: ReactNode }) {
  return (
    <Primitive.SelectItem
      className={cn("relative flex min-h-8 cursor-default items-center gap-2 rounded-md py-1 pr-8 pl-2 outline-none select-none data-disabled:opacity-50 data-highlighted:bg-secondary pointer-coarse:min-h-10", className as string)}
      {...props}
    >
      <Primitive.SelectItemText>{typeof children === "string" ? children : () => children}</Primitive.SelectItemText>
      <Primitive.SelectItemIndicator className="absolute right-2">
        <CheckIcon />
      </Primitive.SelectItemIndicator>
    </Primitive.SelectItem>
  );
}
