import type { ComponentProps } from "react";
import { cn } from "@/lib/utils";

const MARK = "before:scale-0 before:content-[''] checked:before:scale-100";
const BOX = "grid shrink-0 cursor-pointer appearance-none place-content-center border border-input bg-card checked:border-primary checked:bg-primary disabled:cursor-not-allowed disabled:opacity-50 forced-colors:appearance-auto";

/* Native inputs, so that a form works before its script and without one. The label around or beside them is the target. */

export function Checkbox({ className, ...props }: ComponentProps<"input">) {
  return (
    <input
      type="checkbox"
      data-slot="checkbox"
      className={cn(BOX, MARK, "size-4 rounded-sm before:size-2.5 before:bg-primary-foreground before:[clip-path:polygon(14%_44%,0_60%,40%_96%,100%_18%,84%_4%,38%_66%)] indeterminate:border-primary indeterminate:bg-primary indeterminate:before:scale-100 indeterminate:before:[clip-path:inset(40%_0)]", className)}
      {...props}
    />
  );
}

export function Radio({ className, ...props }: ComponentProps<"input">) {
  return <input type="radio" data-slot="radio" className={cn(BOX, MARK, "size-4 rounded-full before:size-1.5 before:rounded-full before:bg-primary-foreground", className)} {...props} />;
}

/** For what takes effect at once, or stands for on and off. */
export function Switch({ className, ...props }: ComponentProps<"input">) {
  return (
    <input
      type="checkbox"
      role="switch"
      data-slot="switch"
      className={cn(
        "inline-flex h-5 w-8 shrink-0 cursor-pointer appearance-none items-center rounded-full bg-input p-0.5 transition-colors before:size-4 before:rounded-full before:bg-background before:transition-transform before:content-[''] checked:bg-primary checked:before:translate-x-3 checked:before:bg-primary-foreground disabled:cursor-not-allowed disabled:opacity-50 forced-colors:appearance-auto",
        className,
      )}
      {...props}
    />
  );
}
