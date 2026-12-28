import type { ComponentProps } from "react";
import { cn } from "@/lib/utils";

/* No box that scrolls around it: the heads stick to the page, and a table that does not fit drops columns. */

export function Table({ className, ...props }: ComponentProps<"table">) {
  return <table data-slot="table" className={cn("w-full border-separate border-spacing-0 text-left text-sm", className)} {...props} />;
}

export const TableHeader = (props: ComponentProps<"thead">) => <thead data-slot="table-header" {...props} />;
export const TableBody = (props: ComponentProps<"tbody">) => <tbody data-slot="table-body" {...props} />;

export function TableRow({ className, ...props }: ComponentProps<"tr">) {
  return <tr data-slot="table-row" className={cn("group/row transition-colors [tbody>&]:hover:bg-muted [tbody>&]:aria-selected:bg-accent", className)} {...props} />;
}

/** 28 px, and sticky under the top bar. */
export function TableHead({ className, ...props }: ComponentProps<"th">) {
  return (
    <th
      data-slot="table-head"
      scope="col"
      className={cn("sticky top-(--sticky-top) z-10 h-7 border-b bg-well px-2 text-2xs font-normal whitespace-nowrap text-faint first:pl-(--gutter) last:pr-(--gutter)", className)}
      {...props}
    />
  );
}

/** At least 40 px, 44 on touch. */
export function TableCell({ className, ...props }: ComponentProps<"td">) {
  return <td data-slot="table-cell" className={cn("h-10 border-b px-2 py-1.5 first:pl-(--gutter) last:pr-(--gutter) pointer-coarse:h-11", className)} {...props} />;
}
