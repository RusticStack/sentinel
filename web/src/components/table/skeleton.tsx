import { Skeleton } from "@/components/ui/skeleton";

/** The rows of a table that is being read, at their final height. They show themselves only when the read takes a while. */
export function TableSkeleton({ label, rows = 8, columns = 4 }: { /** "Reading the members". */ label: string; rows?: number; columns?: number }) {
  return (
    <div role="status" className="animate-[arrive_180ms_200ms_both] border-t motion-reduce:animate-none">
      <span className="sr-only">{label}</span>
      <div className="h-7 border-b bg-well max-md:hidden" />
      {Array.from({ length: rows }, (_, row) => (
        <div key={row} className="flex h-13 items-center gap-4 border-b px-(--gutter) md:h-10">
          {Array.from({ length: columns }, (_, column) => (
            <div key={column} className={`flex-1 ${column ? "max-md:hidden" : ""}`}>
              <Skeleton className={`h-3 ${["w-40", "w-28", "w-20", "w-24"][(row + column) % 4]}`} />
            </div>
          ))}
        </div>
      ))}
    </div>
  );
}
