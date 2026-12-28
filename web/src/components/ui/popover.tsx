"use client";
import * as Primitive from "@ui-sdk/react/popover";
import type { ComponentProps } from "react";
import { cn } from "@/lib/utils";

export const Popover = Primitive.Popover;
export const PopoverTrigger = Primitive.PopoverTrigger;
export const PopoverClose = Primitive.PopoverClose;

/** Needs a `PopoverTitle` or an `aria-label`. */
export function PopoverContent({ align = "start", sideOffset = 4, className, ...props }: ComponentProps<typeof Primitive.PopoverContent>) {
  return (
    <Primitive.PopoverContent
      align={align}
      sideOffset={sideOffset}
      className={cn("w-72 max-w-[calc(100vw-1rem)] rounded-lg bg-popover p-4 text-sm text-popover-foreground shadow-overlay outline-none transition-opacity duration-100 data-ending-style:opacity-0 data-starting-style:opacity-0", className as string)}
      {...props}
    />
  );
}

export function PopoverTitle({ className, ...props }: ComponentProps<typeof Primitive.PopoverTitle>) {
  return <Primitive.PopoverTitle className={cn("text-sm font-medium", className as string)} {...props} />;
}

export function PopoverDescription({ className, ...props }: ComponentProps<typeof Primitive.PopoverDescription>) {
  return <Primitive.PopoverDescription className={cn("text-muted-foreground", className as string)} {...props} />;
}
