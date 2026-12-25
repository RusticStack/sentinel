import { cn } from "@/lib/utils";

/** A hairline that means nothing by itself. */
export function Separator({ vertical, className }: { vertical?: boolean; className?: string }) {
  return <div data-slot="separator" aria-hidden="true" className={cn("shrink-0 bg-border", vertical ? "w-px self-stretch" : "h-px w-full", className)} />;
}
