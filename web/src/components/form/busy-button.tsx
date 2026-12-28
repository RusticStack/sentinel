"use client";
import type { ComponentProps } from "react";
import { Button } from "@/components/ui/button";

/** `busy` keeps the button in place and focusable while its work runs, and ignores further presses. */
export function BusyButton({ busy = false, onClick, ...rest }: ComponentProps<typeof Button> & { busy?: boolean }) {
  return <Button {...rest} aria-disabled={busy || undefined} onClick={(event) => (busy ? event.preventDefault() : onClick?.(event))} />;
}
