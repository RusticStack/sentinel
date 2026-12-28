import { cn } from "@/lib/utils";

/** The place of something that is being read, in its size. The part that holds it says once what is read. */
export function Skeleton({ className }: { className?: string }) {
  return <span data-slot="skeleton" aria-hidden="true" className={cn("block animate-pulse rounded-sm bg-accent motion-reduce:animate-none", className)} />;
}
