"use client";
import * as Primitive from "@ui-sdk/react/alert-dialog";
import type { ComponentProps, ReactNode } from "react";
import { cn } from "@/lib/utils";
import { Button } from "./button";
import { BACKDROP, DIALOG } from "./dialog";

/* A question that a press beside it does not answer. The header and the footer are those of `dialog`. */

export const AlertDialog = Primitive.AlertDialog;
export const AlertDialogTrigger = Primitive.AlertDialogTrigger;

export function AlertDialogContent({ className, ...props }: ComponentProps<typeof Primitive.AlertDialogContent>) {
  return (
    <>
      <Primitive.AlertDialogBackdrop className={BACKDROP} />
      <Primitive.AlertDialogContent className={cn(DIALOG, className as string)} {...props} />
    </>
  );
}

export function AlertDialogTitle({ className, ...props }: ComponentProps<typeof Primitive.AlertDialogTitle>) {
  return <Primitive.AlertDialogTitle className={cn("text-base", className as string)} {...props} />;
}

export function AlertDialogDescription({ className, ...props }: ComponentProps<typeof Primitive.AlertDialogDescription>) {
  return <Primitive.AlertDialogDescription className={cn("text-muted-foreground", className as string)} {...props} />;
}

/** Goes back without a change. The button that does the thing is a `Button`, which closes the dialog once it is done. */
export const AlertDialogCancel = ({ children = "Cancel" }: { children?: ReactNode }) => <Primitive.AlertDialogClose render={<Button />}>{children}</Primitive.AlertDialogClose>;
