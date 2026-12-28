import type { ComponentProps } from "react";
import { cn } from "@/lib/utils";

/** A field with something in it before or after the text: an icon, a unit, a key, a small button. */
export function InputGroup({ className, ...props }: ComponentProps<"div">) {
  return (
    <div
      data-slot="input-group"
      className={cn(
        "flex h-8 w-full min-w-0 items-center gap-2 rounded-md border border-input bg-card px-2.5 text-muted-foreground has-disabled:opacity-50 has-aria-invalid:border-fail has-[input:focus-visible]:outline-2 has-[input:focus-visible]:outline-offset-2 has-[input:focus-visible]:outline-ring pointer-coarse:h-10",
        className,
      )}
      {...props}
    />
  );
}

export function InputGroupInput({ className, ...props }: ComponentProps<"input">) {
  return (
    <input
      data-slot="input-group-input"
      className={cn(
        "h-full w-full min-w-0 flex-1 bg-transparent text-base font-normal tracking-normal text-foreground outline-none placeholder:text-faint md:pointer-fine:text-sm [&::-webkit-search-cancel-button]:hidden",
        className,
      )}
      {...props}
    />
  );
}
