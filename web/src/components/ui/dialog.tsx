"use client";
import * as Primitive from "@ui-sdk/react/dialog";
import type { ComponentProps, ReactNode } from "react";
import { cn } from "@/lib/utils";
import { Button } from "./button";
import { XIcon } from "./icons";

export const BACKDROP = "fixed inset-0 bg-scrim transition-opacity duration-100 data-ending-style:opacity-0 data-starting-style:opacity-0";
/** Centered by margins: a translation would put its text between pixels. */
export const DIALOG =
  "fixed inset-0 m-auto flex h-fit max-h-[calc(100dvh-2rem)] w-[calc(100%-2rem)] max-w-md flex-col gap-4 overflow-y-auto rounded-lg border-0 bg-popover p-5 text-sm text-popover-foreground shadow-overlay outline-none transition-opacity duration-100 data-ending-style:opacity-0 data-starting-style:opacity-0";

export const Dialog = Primitive.Dialog;
export const DialogTrigger = Primitive.DialogTrigger;
export const DialogClose = Primitive.DialogClose;

/** Needs a `DialogTitle`. */
export function DialogContent({ closeButton = true, className, children, ...props }: Omit<ComponentProps<typeof Primitive.DialogContent>, "children"> & { closeButton?: boolean; children: ReactNode }) {
  return (
    <>
      <Primitive.DialogBackdrop className={BACKDROP} />
      <Primitive.DialogContent className={cn(DIALOG, className as string)} {...props}>
        {children}
        {closeButton ? (
          <Primitive.DialogClose render={<Button variant="ghost" size="icon-sm" className="absolute top-3.5 right-3.5" />} aria-label="Close">
            <XIcon />
          </Primitive.DialogClose>
        ) : null}
      </Primitive.DialogContent>
    </>
  );
}

export const DialogHeader = ({ children }: { children: ReactNode }) => <div className="flex flex-col gap-1.5 pr-8">{children}</div>;
export const DialogFooter = ({ children }: { children: ReactNode }) => <div className="flex flex-col-reverse gap-2 pt-1 sm:flex-row sm:justify-end">{children}</div>;

export function DialogTitle({ className, ...props }: ComponentProps<typeof Primitive.DialogTitle>) {
  return <Primitive.DialogTitle className={cn("text-base", className as string)} {...props} />;
}

export function DialogDescription({ className, ...props }: ComponentProps<typeof Primitive.DialogDescription>) {
  return <Primitive.DialogDescription className={cn("text-muted-foreground", className as string)} {...props} />;
}
