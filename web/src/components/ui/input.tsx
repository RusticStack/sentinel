import type { ComponentProps } from "react";
import { cn } from "@/lib/utils";

/** What every field shares. Its text is 16 px under a finger, where iOS would zoom into anything smaller. */
export const fieldLook =
  "w-full min-w-0 rounded-md border border-input bg-card text-base font-normal tracking-normal text-foreground placeholder:text-faint disabled:opacity-50 aria-invalid:border-fail md:pointer-fine:text-sm";

/** 32 px high, or 40 with `large` and on touch. */
export function Input({ large, className, ...props }: ComponentProps<"input"> & { large?: boolean }) {
  return <input data-slot="input" className={cn(fieldLook, "px-2.5", large ? "h-10" : "h-8 pointer-coarse:h-10", className)} {...props} />;
}
