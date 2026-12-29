import { Board } from "@/components/page/layouts";
import { Skeleton } from "@/components/ui/skeleton";

const Bars = ({ widths }: { widths: string[] }) =>
  widths.map((width) => (
    <div key={width} className="flex h-14.5 flex-col justify-center gap-2 not-first:border-t px-(--gutter) pl-[calc(var(--gutter)+26px)]">
      <span style={{ width }}>
        <Skeleton className="h-3.5 w-full" />
      </span>
      <Skeleton className="h-3 w-40" />
    </div>
  ));

/** The page in its own measures, before anything is known. */
export const OverviewSkeleton = () => (
  <div role="status">
    <span className="sr-only">Reading what goes on</span>
    <div aria-hidden="true" className="-mt-px">
      <Board
        head={
          <div className="px-(--gutter) pt-6 pb-5">
            <Skeleton className="h-6 w-3/5" />
          </div>
        }
        below={<Bars widths={["40%", "32%", "46%", "37%"]} />}
        rail={
          <>
            <div className="h-37 px-(--gutter) pt-3">
              <Skeleton className="h-3.5 w-28" />
              <Skeleton className="mt-4 h-16 w-full" />
            </div>
            <div className="flex h-60 flex-col gap-5 border-t px-(--gutter) pt-3">
              {[0, 1, 2, 3, 4, 5].map((i) => (
                <Skeleton key={i} className="h-3 w-full" />
              ))}
            </div>
          </>
        }
      >
        <Bars widths={["52%", "38%", "61%", "44%", "57%", "35%"]} />
      </Board>
    </div>
  </div>
);
