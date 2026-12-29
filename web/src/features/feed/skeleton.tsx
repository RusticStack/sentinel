import { LIST_ROW } from "@/components/table/list-row";
import { Skeleton } from "@/components/ui/skeleton";

const WIDTHS = ["62%", "44%", "71%", "53%", "38%", "66%", "49%", "58%", "42%", "69%"];

/** The list in its own measures, before the runs are there. */
export const RunsSkeleton = () => (
  <div role="status">
    <span className="sr-only">Reading runs</span>
    <div aria-hidden="true">
      <div className="flex gap-2 border-b px-(--gutter) py-3 max-lg:flex-wrap">
        <Skeleton className="h-8 w-80 max-lg:w-full pointer-coarse:h-10" />
        {["w-20", "w-22", "w-20", "w-18", "w-20"].map((width, i) => (
          <Skeleton key={i} className={`h-8 pointer-coarse:h-10 ${width}`} />
        ))}
      </div>
      {WIDTHS.map((width) => (
        <div key={width} className={`border-b ${LIST_ROW}`}>
          <Skeleton className="mt-0.5 size-4" />
          <span className="flex h-9.5 flex-col justify-between py-1" style={{ width }}>
            <Skeleton className="h-3 w-full" />
            <Skeleton className="h-2.5 w-3/5" />
          </span>
          <span className="flex h-9.5 flex-col items-end justify-between py-1">
            <Skeleton className="h-2.5 w-16" />
            <Skeleton className="h-2.5 w-8" />
          </span>
        </div>
      ))}
    </div>
  </div>
);
