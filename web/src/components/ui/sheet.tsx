"use client";
import * as Primitive from "@ui-sdk/react/dialog";
import type { ComponentProps, ReactNode } from "react";
import { cn } from "@/lib/utils";
import { BACKDROP } from "./dialog";

export const Sheet = Primitive.Dialog;
export const SheetTrigger = Primitive.DialogTrigger;
export const SheetClose = Primitive.DialogClose;
export const SheetTitle = Primitive.DialogTitle;

/** A panel along one side of the window. Needs a `SheetTitle`, `sr-only` where it is plain what it is. */
export function SheetContent({ side = "left", className, children, ...props }: Omit<ComponentProps<typeof Primitive.DialogContent>, "children"> & { side?: "left" | "right"; children: ReactNode }) {
  return (
    <>
      <Primitive.DialogBackdrop className={BACKDROP} />
      <Primitive.DialogContent
        className={cn(
          "fixed inset-y-0 m-0 flex h-dvh max-h-none w-72 max-w-[calc(100%-3rem)] flex-col overflow-y-auto border-0 bg-popover text-sm text-popover-foreground shadow-overlay outline-none transition-[opacity,translate] duration-[180ms] ease-out data-ending-style:opacity-0 data-starting-style:opacity-0",
          side === "left" ? "right-auto left-0 data-ending-style:-translate-x-1 data-starting-style:-translate-x-1" : "right-0 left-auto data-ending-style:translate-x-1 data-starting-style:translate-x-1",
          className as string,
        )}
        {...props}
      >
        {children}
      </Primitive.DialogContent>
    </>
  );
}
