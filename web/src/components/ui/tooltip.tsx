"use client";
import * as Primitive from "@ui-sdk/react/tooltip";
import type { ComponentProps } from "react";
import { cn } from "@/lib/utils";

/** Only ever repeats or completes what the trigger's own name says: nobody on a touch screen sees it. */
export const Tooltip = ({ delay = 300, ...props }: ComponentProps<typeof Primitive.Tooltip>) => <Primitive.Tooltip delay={delay} {...props} />;
export const TooltipTrigger = Primitive.TooltipTrigger;

export function TooltipContent({ sideOffset = 6, className, ...props }: ComponentProps<typeof Primitive.TooltipContent>) {
  return (
    <Primitive.TooltipContent
      sideOffset={sideOffset}
      className={cn("flex w-max max-w-xs items-center gap-2 rounded-md bg-popover px-2 py-1 text-xs text-popover-foreground shadow-overlay transition-opacity duration-100 data-ending-style:opacity-0 data-starting-style:opacity-0", className as string)}
      {...props}
    />
  );
}
