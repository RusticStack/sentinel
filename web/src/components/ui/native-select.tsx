import type { ComponentProps } from "react";
import { cn } from "@/lib/utils";
import { ChevronDownIcon } from "./icons";
import { fieldLook } from "./input";

/** The browser's own select, for up to 30 entries. `className` is for the box around it. */
export function NativeSelect({ small, className, ...props }: ComponentProps<"select"> & { small?: boolean }) {
  return (
    <span className={cn("relative inline-flex", className)}>
      <select data-slot="native-select" className={cn(fieldLook, "appearance-none truncate pr-8 pl-2.5 pointer-coarse:h-10", small ? "h-7" : "h-8")} {...props} />
      <ChevronDownIcon className="pointer-events-none absolute top-1/2 right-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
    </span>
  );
}
