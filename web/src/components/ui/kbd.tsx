import type { ComponentProps } from "react";
import { cn } from "@/lib/utils";

/** One key. Several stand side by side: `<Kbd>G</Kbd> <Kbd>R</Kbd>`. */
export function Kbd({ className, ...props }: ComponentProps<"kbd">) {
  return (
    <kbd
      data-slot="kbd"
      className={cn("inline-flex h-5 min-w-5 items-center justify-center rounded-md border border-line-strong px-1 font-sans text-2xs text-muted-foreground select-none pointer-coarse:hidden", className)}
      {...props}
    />
  );
}
