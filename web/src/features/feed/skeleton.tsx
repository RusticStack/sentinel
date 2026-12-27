import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";
import { COLUMNS } from "./columns";

const WIDTHS = ["62%", "44%", "71%", "53%", "38%", "66%", "49%", "58%", "42%", "69%", "51%", "60%"];

/** The list in its own measures, before the runs are there. */
export const RunsSkeleton = () => (
  <div className="grid flex-1 grid-cols-[minmax(0,1fr)] xl:grid-cols-[minmax(0,1fr)_23rem]" role="status">
    <span className="sr-only">Reading runs</span>
    <div className="min-w-0 xl:border-r" aria-hidden="true">
      <div className="flex flex-wrap gap-2 px-(--gutter) py-3">
        <Skeleton className="h-8 w-60 max-sm:w-full pointer-coarse:h-10" />
        <Skeleton className="h-8 w-36 pointer-coarse:h-10" />
        <Skeleton className="h-8 max-w-72 flex-1 pointer-coarse:h-10" />
      </div>
      <div className="h-7 border-y bg-well max-lg:h-px max-lg:border-b-0" />
      <div className="h-8 border-b" />
      {WIDTHS.map((width) => (
        <div key={width} className={cn("grid h-[41px] grid-cols-[14px_minmax(0,1fr)_40px] items-center gap-x-3 border-b px-(--gutter) max-lg:h-[57px] lg:gap-x-4", COLUMNS)}>
          <Skeleton className="size-3.5" />
          <Skeleton className="h-3 w-20 max-lg:hidden" />
          <span style={{ width }}>
            <Skeleton className="h-3 w-full" />
          </span>
          <Skeleton className="h-3 w-full max-lg:hidden" />
          <Skeleton className="h-3 w-full" />
        </div>
      ))}
    </div>
    <div className="max-xl:hidden" aria-hidden="true">
      <div className="flex h-32 flex-col gap-3 border-b px-(--gutter) pt-4">
        <Skeleton className="h-3 w-24" />
        <Skeleton className="h-4 w-56" />
        <Skeleton className="h-3 w-40" />
      </div>
    </div>
  </div>
);
