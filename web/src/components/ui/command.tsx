"use client";
import * as Primitive from "@ui-sdk/react/command";
import type { ComponentProps, ReactNode } from "react";
import { cn } from "@/lib/utils";
import { SearchIcon } from "./icons";

export function Command({ className, ...props }: ComponentProps<typeof Primitive.Command>) {
  return <Primitive.Command className={cn("flex w-full flex-col overflow-hidden", className as string)} {...props} />;
}

/** The field, over the whole width. `aria-label` names it. */
export function CommandInput({ className, ...props }: ComponentProps<typeof Primitive.CommandInput>) {
  return (
    <div className="flex h-12 shrink-0 items-center gap-2.5 border-b px-4 text-muted-foreground">
      <SearchIcon />
      <Primitive.CommandInput className={cn("h-full min-w-0 flex-1 bg-transparent text-base font-normal text-foreground outline-none placeholder:text-faint", className as string)} {...props} />
    </div>
  );
}

export function CommandList({ className, ...props }: ComponentProps<typeof Primitive.CommandList>) {
  return <Primitive.CommandList className={cn("max-h-[min(30rem,60dvh)] scroll-py-2 overflow-x-hidden overflow-y-auto p-2 outline-none", className as string)} {...props} />;
}

export function CommandEmpty({ className, ...props }: ComponentProps<typeof Primitive.CommandEmpty>) {
  return <Primitive.CommandEmpty className={cn("text-muted-foreground data-empty:px-2 data-empty:py-6", className as string)} {...props} />;
}

export function CommandGroup({ heading, children, ...props }: Omit<ComponentProps<typeof Primitive.CommandGroup>, "children"> & { heading: ReactNode; children: ReactNode }) {
  return (
    <Primitive.CommandGroup {...props}>
      <Primitive.CommandGroupLabel className="px-2 pt-3 pb-1 text-xs text-faint">{heading}</Primitive.CommandGroupLabel>
      {children}
    </Primitive.CommandGroup>
  );
}

export function CommandItem({ className, ...props }: ComponentProps<typeof Primitive.CommandItem>) {
  return (
    <Primitive.CommandItem
      className={cn("flex min-h-9 cursor-default items-center gap-2.5 rounded-md px-2 py-1 text-sm outline-none select-none data-disabled:opacity-50 data-highlighted:bg-secondary pointer-coarse:min-h-11", className as string)}
      {...props}
    />
  );
}
