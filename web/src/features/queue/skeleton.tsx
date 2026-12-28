import { Skeleton } from "@/components/ui/skeleton";

export const QueueSkeleton = () => (
  <div role="status">
    <span className="sr-only">Reading the queue</span>
    <div aria-hidden="true">
      <div className="px-(--gutter) pt-6 pb-5">
        <Skeleton className="h-6 w-72" />
      </div>
      <div className="h-7 border-y bg-well max-lg:hidden" />
      {["48%", "36%", "57%", "41%"].map((width) => (
        <div key={width} className="flex h-14 flex-col justify-center gap-2 border-b px-(--gutter) pl-[calc(var(--gutter)+30px)]">
          <span style={{ width }}>
            <Skeleton className="h-3.5 w-full" />
          </span>
          <Skeleton className="h-3 w-48" />
        </div>
      ))}
    </div>
  </div>
);
